# TODO: Add feature to backtrack application history and know about allotment status of previous applications.
# This will help in making informed decisions for future applications. And also inform users on account fail.
"""
Rough, editable skeleton for:
- Root processing necessity check (same login flow as users)
- Google Sheets credential source
- Robust login + forced password change recovery
- Category-based task execution with dynamic endpoints
- Secure logout with server-side JWT invalidation

Designed for live editing and extension.
"""

import os
import requests
import uuid
import json
import gspread
from datetime import datetime
from google.oauth2.service_account import Credentials
from dotenv import load_dotenv
from dataclasses import dataclass, field
from typing import Optional
from utils import _int_or_default, _nearest_10_up
from vault import DecryptionError, Secret, load_private_key, reveal_all, wipe, build_json_body
from notifications import HostReport, TeamAlert, notify_host, notify_team


load_dotenv()


@dataclass
class UserContext:
    host_id: Optional[int] = None
    username: Optional[str] = None
    kitta: Optional[int] = None
    crn: Optional[str] = field(default=None, repr=False)
    mpin: Optional[Secret] = field(default=None, repr=False)  # ciphertext until the apply request
    price_up_limit: Optional[float] = None
    email: Optional[str] = None
    boid: Optional[str] = None
    customer_id: Optional[int] = None
    account_number: Optional[str] = None
    account_branch_id: Optional[int] = None
    account_type_id: Optional[int] = None
    bank_id: Optional[int] = None
    demat: Optional[str] = None


@dataclass
class BatchLog:
    batch_id: str
    started_at: datetime
    finished_at: datetime | None = None
    status: str = "RUNNING"  # RUNNING | SUCCESS | FAILED
    total_users: int = 0
    users_processed: int = 0
    users_failed: int = 0
    termination_reason: str | None = None


@dataclass
class ExecutionLog:
    timestamp: datetime
    batch_id: str
    user_identifier: str | None
    step: str
    action: str
    target: str | None
    outcome: str  # OK | SKIPPED | FAILED
    reason: str | None
    http: dict | None = None


# =========================
# Shared session context (reused)
# =========================


class SessionContext:
    def __init__(self, batch_id: str):
        self.batch_id = batch_id
        self.jwt = None
        self.headers = {
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
        }
        self.user: UserContext | None = None
        self.key = None  # RSA private key, loaded once in run()
        self.http = HttpClient(self)
        self.execution_logs: list[ExecutionLog] = []
        # companyShareId -> {"share_per_unit", "close_date"} from company_path, filled by the affordability check
        self.company_details_by_id: dict = {}

    def set_jwt(self, jwt: str):
        self.jwt = jwt
        self.headers["Authorization"] = jwt

    def set_user(self, user: UserContext):
        self.user = user

    def clear(self):
        self.jwt = None
        self.user = None
        self.headers.pop("Authorization", None)


class HttpClient:
    def __init__(self, session: SessionContext):
        self.session = session
        self.base_url = os.environ["base_url"].rstrip("/")
        # (connect, read) seconds; runner is far from Nepal and MeroShare is slow on IPO days.
        # No retries on timeout: a retried login risks lockout, a retried apply risks a duplicate.
        self.timeout = (
            _int_or_default(os.environ.get("HTTP_CONNECT_TIMEOUT"), 10),
            _int_or_default(os.environ.get("HTTP_READ_TIMEOUT"), 60),
        )

    def get(self, path):
        return self._request("GET", path)

    def post(self, path, json):
        return self._request("POST", path, json)

    def post_secret(self, path, payload: dict, secrets: dict[str, bytearray]):
        """
        POST where `secrets` (already revealed bytearrays) are spliced into the
        body without becoming str. Body and secrets are zeroed afterwards,
        whether the request succeeds or not.
        """
        body = None
        try:
            body = build_json_body(payload, secrets)
            return self._request("POST", path, data=body)
        finally:
            wipe(body)
            for buf in secrets.values():
                wipe(buf)

    def _request(self, method, path, json=None, data=None):
        path = path.lstrip("/")
        url = f"{self.base_url}/{path}"
        try:
            resp = requests.request(
                method, url, headers=self.session.headers, json=json, data=data,
                timeout=self.timeout,
            )
            if data is not None:
                # requests keeps the sent body on resp.request; drop that reference
                resp.request.body = None
            self.session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=self.session.batch_id,
                    user_identifier=self.session.user.username
                    if self.session.user
                    else None,
                    step="HTTP",
                    action=f"{method} {path}",
                    target=None,
                    outcome="OK" if resp.ok else "FAILED",
                    # secret-bearing requests: the body may be echoed back, so never log it
                    reason=None if resp.ok else (
                        f"HTTP {resp.status_code}" if data is not None else resp.text[:120]
                    ),
                    http={"status": resp.status_code},
                )
            )
            return resp

        except Exception as e:
            if data is not None and getattr(e, "request", None) is not None:
                e.request.body = None
            self.session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=self.session.batch_id,
                    user_identifier=self.session.user.username
                    if self.session.user
                    else None,
                    step="HTTP",
                    action=f"{method} {path}",
                    target=None,
                    outcome="FAILED",
                    reason=str(e),
                    http=None,
                )
            )
            raise


# =========================
# Login result types
# =========================


class LoginResult:
    SUCCESS = "success"
    INVALID = "invalid"
    FORCE_PW_CHANGE = "force_pw_change"
    EXPIRED = "expired"
    IMMATURE = "immature"
    PASSWORD_STUCK = "password_stuck"  # forced change could not be rotated back; account is on TEMP_PASSWORD


class BankService:
    def __init__(self, session: SessionContext):
        self.session = session

    def load_bank_details(self):
        user = self.session.user
        # 1. Get bankId
        bank_resp = self.session.http.get(path=os.environ["bank_path"])
        bank_resp.raise_for_status()
        banking_info = bank_resp.json()
        if not banking_info:
            # User ASBA bank has not registered CRN Number in C-ASBA. 
            return False

        # BUG: assuming the last one is the correct bank - need a better way to identify the right bank if multiple exist
        b_index = len(banking_info) - 1
        bank_id = banking_info[b_index]["id"]
        user.bank_id = bank_id

        # 2. Get bank account details
        detail_resp = self.session.http.get(
            path=f"{os.environ['mybank_path'].rstrip('/')}/{bank_id}"
        )
        detail_resp.raise_for_status()
        data = detail_resp.json()[0]

        # 3. Store once in user context
        user.customer_id = data["id"]
        user.account_number = data["accountNumber"]
        user.account_branch_id = data["accountBranchId"]
        user.account_type_id = data["accountTypeId"]

        # 4. Get DEMAT details
        own = self.session.http.get(path=os.environ["ownDetail_path"]).json()
        user.demat = own["demat"]
        user.boid = own["boid"]

        return True


def account_password(creds: dict) -> Secret:
    """Root creds carry a Secret under "Password"; sheet rows carry ciphertext under "EncPassword"."""
    password = creds.get("Password")
    if isinstance(password, Secret):
        return password
    return Secret.from_cipher(creds.get("EncPassword"), "Password")


# =========================
# Login service (used everywhere)
# =========================


class LoginService:
    def __init__(self, session: SessionContext):
        self.session = session

    def logout(self):
        logout_path = os.environ.get("LOGOUT_PATH")
        if logout_path and self.session.jwt:
            self.session.http.get(path=logout_path)
        self.session.clear()

    def _call_login_api(self, creds: dict, password: Secret):
        login_path = os.environ.get("LOGIN_PATH")
        login_payload = {
            "clientId": creds.get("ClientId"),
            "username": creds.get("Username"),
        }
        # decrypted only here, wiped by post_secret right after the request
        secrets = reveal_all(self.session.key, {"password": password})
        return self.session.http.post_secret(login_path, login_payload, secrets)

    def login(self, creds: dict, password_override: Secret | None = None) -> str:
        self.session.clear()
        try:
            login = self._call_login_api(creds, password_override or account_password(creds))
        except DecryptionError as e:
            # nothing was sent, so no lockout risk
            self.session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=self.session.batch_id,
                    user_identifier=creds.get("Username"),
                    step="CREDENTIAL",
                    action="DECRYPT",
                    target=None,
                    outcome="SKIPPED",
                    reason=str(e),
                )
            )
            return LoginResult.INVALID

        # invalid password
        if login.status_code == 401:
            self.session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=self.session.batch_id,
                    user_identifier=creds.get("Username"),
                    step="CREDENTIAL",
                    action="CHECK_PASSWORD",
                    target=None,
                    outcome="SKIPPED",
                    reason="UNAUTHORIZED",
                )
            )
            body = login.json()
            if body.get("errorCode") == 401:
                return LoginResult.INVALID
        body = login.json()

        # priority: expired accounts first
        if body.get("accountExpired") or body.get("dematExpired"):
            self.session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=self.session.batch_id,
                    user_identifier=creds.get("Username"),
                    step="ACT_HEALTH",
                    action="CHECK_VALIDITY",
                    target=None,
                    outcome="SKIPPED",
                    reason="DEMAT/MEROSHARE EXPIRED",
                )
            )
            return LoginResult.EXPIRED

        if body.get("isTransactionPINReset") or body.get(
            "isTransactionPINNotSetBefore"
        ):
            self.session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=self.session.batch_id,
                    user_identifier=creds.get("Username"),
                    step="ACT_HEALTH",
                    action="CHECK_MATURITY",
                    target=None,
                    outcome="SKIPPED",
                    reason="ACCOUNT_IMMATURE",
                )
            )
            return LoginResult.IMMATURE

        jwt_token = login.headers.get("Authorization")
        self.session.set_jwt(jwt_token)

        default_kitta = int(os.environ["default_kitta"])
        default_price_up_limit = int(os.environ["default_price_up_limit"])
        raw_kitta = _int_or_default(creds.get("Kitta"), default_kitta)

        # ✅ set user context
        user = UserContext(
            host_id=creds.get("HostId"),
            crn=creds.get("CRN"),
            kitta=_nearest_10_up(raw_kitta),
            mpin=Secret.from_cipher(creds.get("EncMPin"), "MPin"),
            price_up_limit=_int_or_default(creds.get("PriceUpLimit"), default_price_up_limit),
            email=creds.get("Email"),
            username=creds.get("Username"),
        )
        self.session.set_user(user)

        if body.get("passwordExpired") or body.get("changePassword"):
            self.session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=self.session.batch_id,
                    user_identifier=creds.get("Username"),
                    step="FORCE",
                    action="PW_SCREENING",
                    target=None,
                    outcome="LOGIN_FREEZE",
                    reason="PW_RESET_FORCELY",
                )
            )
            return LoginResult.FORCE_PW_CHANGE

        # ✅ load bank info ONCE
        if not BankService(self.session).load_bank_details():
            self.session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=self.session.batch_id,
                    user_identifier=creds.get("Username"),
                    step="BANK_HEALTH",
                    action="CHECK_MATURITY",
                    target=None,
                    outcome="SKIPPED",
                    reason="ASBA bank has not registered CRN Number in C-ASBA",
                )
            )
            self.logout()
            return LoginResult.IMMATURE

        return LoginResult.SUCCESS


# =========================
# Password change handler
# =========================


class PasswordChangeHandler:
    def __init__(self, session: SessionContext, login_service: LoginService):
        # IMPORTANT: session is a shared object reference
        self.session = session
        self.login_service = login_service

    def _change_password(self, old_pw: Secret, new_pw: Secret) -> bool:
        pw_change_path = os.environ.get("PW_CHANGE_PATH")
        secrets = reveal_all(
            self.session.key,
            {"oldPassword": old_pw, "newPassword": new_pw, "confirmPassword": new_pw},
        )
        resp = self.session.http.post_secret(pw_change_path, {}, secrets)
        return resp.ok

    def _log_failure(self, creds, action, reason):
        self.session.execution_logs.append(
            ExecutionLog(
                timestamp=datetime.now(),
                batch_id=self.session.batch_id,
                user_identifier=creds.get("Username"),
                step="FORCE",
                action=action,
                target=None,
                outcome="FAILED",
                reason=reason,
            )
        )

    def recover_login(self, creds: dict):
        """
        Flow:
        pw-change -> login -> pw-change -> login
        All operations mutate the SAME SessionContext object.
        The creds dict is never modified; passwords stay ciphertext until each request.
        """
        original_password = account_password(creds)
        temp_pw = Secret.from_plain(os.environ["TEMP_PASSWORD"])

        try:
            # change to temp password (uses current JWT)
            if not self._change_password(original_password, temp_pw):
                self._log_failure(creds, "PW_TO_TEMP", "change to temp password rejected")
                return LoginResult.INVALID

            # login with temp password (updates SAME session.jwt)
            self.login_service.login(creds, password_override=temp_pw)

            # change back to original password (uses new JWT)
            if not self._change_password(temp_pw, original_password):
                # account is now on the temp password; owner must be told
                self._log_failure(creds, "PW_RESTORE", "ACCOUNT LEFT ON TEMP PASSWORD")
                return LoginResult.PASSWORD_STUCK
        except DecryptionError as e:
            self._log_failure(creds, "PW_DECRYPT", str(e))
            return LoginResult.INVALID

        # final login (updates SAME session.jwt again)
        return self.login_service.login(creds)


# =========================
# Root processing necessity checker
# =========================


class ProcessingNecessityChecker:
    def __init__(self, creds: dict[str, int | str], login_service: LoginService):
        self.creds = creds
        self.login_service = login_service
        self.pw_handler = PasswordChangeHandler(
            session=login_service.session, login_service=login_service
        )

    def should_process(self) -> bool:
        result = self.login_service.login(self.creds)
        if result == LoginResult.FORCE_PW_CHANGE:
            new_result = self.pw_handler.recover_login(self.creds)
            if new_result != LoginResult.SUCCESS:
                return True
        elif result == LoginResult.EXPIRED or result == LoginResult.INVALID:
            return True
        objects = self._fetch_objects()
        self.login_service.logout()
        return bool(objects)

    def _fetch_objects(self):
        issue_payload = {
            "filterFieldParams": [
                {"key": "companyIssue.companyISIN.script", "alias": "Scrip"},
                {
                    "key": "companyIssue.companyISIN.company.name",
                    "alias": "Company Name",
                },
                {
                    "key": "companyIssue.assignedToClient.name",
                    "value": "",
                    "alias": "Issue Manager",
                },
            ],
            "page": 1,
            "size": 10,
            "searchRoleViewConstants": "VIEW_OPEN_SHARE",
            "filterDateParams": [
                {"key": "minIssueOpenDate", "condition": "", "alias": "", "value": ""},
                {"key": "maxIssueCloseDate", "condition": "", "alias": "", "value": ""},
            ],
        }
        currentIssue = self.login_service.session.http.post(
            path=os.environ["issues_path"], json=issue_payload
        )
        return currentIssue.json()["object"]


# =========================
# Google Sheets credential provider
# =========================


class GoogleSheets:
    def __init__(self):
        scopes = ["https://www.googleapis.com/auth/spreadsheets"]
        creds = Credentials.from_service_account_file("credentials.json", scopes=scopes)
        self.client = gspread.authorize(creds)
        self.sheet = self.client.open_by_key(os.environ["SPREADSHEET_ID"])

    def get_users(self):
        ws = self.sheet.worksheet("Encrypted_Credentials")
        values = ws.get_all_records(numericise_ignore=["all"])
        return values

    def get_account_hosts(self):
        ws = self.sheet.worksheet("ActHosts")
        values = ws.get_all_records(numericise_ignore=["all"])
        return values

    def get_hosts_with_accounts(self):
        """
        ActHosts (id, name, email, phone) 1 --- * Credentials (HostId FK -> ActHosts.id).
        Returns [(host, [service_account, ...]), ...] in ActHosts order.
        Accounts whose HostId matches no host are reported and left out.
        """
        hosts = self.get_account_hosts()
        users = self.get_users()

        accounts_by_host: dict[str, list[dict]] = {}
        for user in users:
            host_id = str(user.get("HostId", "")).strip()
            accounts_by_host.setdefault(host_id, []).append(user)

        grouped = []
        for host in hosts:
            host_id = str(host.get("id", "")).strip()
            if not host_id:
                continue
            grouped.append((host, accounts_by_host.pop(host_id, [])))

        # whatever is left has no matching host row
        for host_id, orphans in accounts_by_host.items():
            print(f"Skipping {len(orphans)} account(s) with unknown HostId: {host_id or '[EMPTY]'}")

        return grouped

    def log_batch(self, batch: BatchLog):
        ws = self.sheet.worksheet("BatchLogs")
        ws.append_row(
            [
                batch.batch_id,
                batch.started_at.isoformat(),
                batch.finished_at.isoformat() if batch.finished_at else "",
                batch.status,
                batch.total_users,
                batch.users_processed,
                batch.users_failed,
                batch.termination_reason or "",
            ]
        )

    def flush_execution_logs(self, logs: list[ExecutionLog]):
        if not logs:
            return

        ws = self.sheet.worksheet("ExecutionLogs")
        rows = [
            [
                l.timestamp.isoformat(),
                l.batch_id,
                l.user_identifier or "",
                l.step,
                l.action,
                l.target or "",
                l.outcome,
                l.reason or "",
                json.dumps(l.http or {}),
            ]
            for l in logs
        ]
        ws.append_rows(rows)


# =========================
# Task system
# =========================


# Known 409 CONFLICT answers from DEFAULT_TASK_PATH / REAPPLY_TASK_PATH.
# Matched on a lowercase fragment of MeroShare's "message"; only the code is
# logged, never the response body (the request carried the transaction PIN).
#   fragment -> (reason code for ExecutionLogs, note for the run report)
APPLY_REJECTIONS = {
    "less than minimum value": ("KITTA_BELOW_MINIMUM", "Your kitta is below this issue’s minimum"),
    "invalid crn": ("INVALID_CRN", "CRN needs update"),
    "wrong transaction pin": ("WRONG_MPIN", "PIN needs update"),
}

# Rejections that hit every issue of the account the same way. After one, stop
# submitting for that account this run: a repeated wrong PIN risks a PIN lockout,
# and a bad CRN would just fail again.
ACCOUNT_LEVEL_REJECTIONS = {"WRONG_MPIN", "INVALID_CRN", "DECRYPT_MPIN"}

# account-level rejection -> run report status (HostReport.apply_blocked)
REPORT_STATUS_BY_REJECTION = {
    "WRONG_MPIN": "wrong_mpin",
    "DECRYPT_MPIN": "wrong_mpin",   # stored PIN unusable: same fix for the host (update the PIN)
    "INVALID_CRN": "invalid_crn",
}


def _apply_rejection(resp) -> tuple[str, str]:
    """(reason code, run-report note) for a failed apply response."""
    if resp.status_code == 409:
        try:
            message = str(resp.json().get("message") or "").lower()
        except ValueError:
            message = ""
        for fragment, rejection in APPLY_REJECTIONS.items():
            if fragment in message:
                return rejection
        return "CONFLICT_UNKNOWN", "Submission error"
    return f"HTTP_{resp.status_code}", "Submission error"


class BaseTask:
    def __init__(self, session: SessionContext):
        self.session = session
        # reason code when MeroShare rejected the submission (or the PIN could not be decrypted)
        self.rejection: str | None = None

    def execute(self, obj) -> tuple[bool, str | None]:
        """Returns (submitted_ok, short note for the run report)."""
        payload = self.build_payload(obj)
        url = self.resolve_endpoint(obj)
        try:
            # MPIN decrypted only now, wiped by post_secret right after the request
            secrets = reveal_all(self.session.key, {"transactionPIN": self.session.user.mpin})
        except DecryptionError as e:
            self.session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=self.session.batch_id,
                    user_identifier=self.session.user.username,
                    step="CREDENTIAL",
                    action="DECRYPT",
                    target=obj.get("companyShareId"),
                    outcome="SKIPPED",
                    reason=str(e),
                )
            )
            self.rejection = "DECRYPT_MPIN"
            return False, "PIN needs update"
        resp = self.session.http.post_secret(url, payload, secrets)
        if resp.ok:
            return True, None

        self.rejection, note = _apply_rejection(resp)
        self.session.execution_logs.append(
            ExecutionLog(
                timestamp=datetime.now(),
                batch_id=self.session.batch_id,
                user_identifier=self.session.user.username,
                step="APPLY",
                action="SUBMIT",
                target=obj.get("companyShareId"),
                outcome="FAILED",
                reason=self.rejection,
                http={"status": resp.status_code},
            )
        )
        return False, note

    def build_payload(self, obj):
        raise NotImplementedError

    def resolve_endpoint(self, obj):
        if not obj.get("action"):
            return os.environ.get("DEFAULT_TASK_PATH")
        elif obj.get("action") == "reapply":
            resp = self.session.http.get(
                path=f"{os.environ['reapply_details_path'].rstrip('/')}/{obj['companyShareId']}",
            )
            resp.raise_for_status()

            applicant_form_id = resp.json().get("applicantFormId")

            return f"{os.environ['REAPPLY_TASK_PATH'].rstrip('/')}/{applicant_form_id}"
        return os.environ.get("DEFAULT_TASK_PATH")


class IPOTask(BaseTask):
    def build_payload(self, obj):
        user = self.session.user
        if not user:
            raise RuntimeError("User not logged in")
        return {
            "demat": user.demat,
            "boid": user.boid,
            "accountNumber": user.account_number,
            "customerId": user.customer_id,
            "accountBranchId": user.account_branch_id,
            "accountTypeId": user.account_type_id,
            "appliedKitta": user.kitta,
            "crnNumber": user.crn,
            "companyShareId": obj.get("companyShareId"),
            "bankId": user.bank_id,
        }


# BUG TODO: the right share should retrive the kitta in right proper way a fix is necessary
class RightShareTask(BaseTask):
    def build_payload(self, obj):
        user = self.session.user
        if not user:
            raise RuntimeError("User not logged in")
        return {
            "demat": user.demat,
            "boid": user.boid,
            "accountNumber": user.account_number,
            "customerId": user.customer_id,
            "accountBranchId": user.account_branch_id,
            "accountTypeId": user.account_type_id,
            "appliedKitta": user.kitta,
            "crnNumber": user.crn,
            "companyShareId": obj.get("companyShareId"),
            "bankId": user.bank_id,
        }


class TaskFactory:
    @staticmethod
    def resolve(obj, session):
        company_id = obj["companyShareId"]
        user_id = session.user.username if session.user else None

        # already in process
        if obj.get("action") in ("edit", "inProcess"):
            session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=session.batch_id,
                    user_identifier=user_id,
                    step="ANALYZE",
                    action="CHECK_SHARE_STATE",
                    target=company_id,
                    outcome="SKIPPED",
                    reason="ALREADY_IN_PROCESS",
                )
            )
            return None

        # share group mismatch
        if obj.get("shareGroupName") != "Ordinary Shares":
            session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=session.batch_id,
                    user_identifier=user_id,
                    step="ANALYZE",
                    action="CHECK_SHARE_GROUP",
                    target=company_id,
                    outcome="SKIPPED",
                    reason="NON_ORDINARY_SHARE",
                )
            )
            return None

        # account validity
        if not TaskFactory._is_account_valid(session, company_id):
            session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=session.batch_id,
                    user_identifier=user_id,
                    step="ANALYZE",
                    action="CHECK_ACCOUNT_VALID",
                    target=company_id,
                    outcome="SKIPPED",
                    reason="ACCOUNT_NOT_ELIGIBLE",
                )
            )
            return None

        # affordability
        if not TaskFactory._is_affordable(session, company_id):
            session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=session.batch_id,
                    user_identifier=user_id,
                    step="ANALYZE",
                    action="CHECK_AFFORDABILITY",
                    target=company_id,
                    outcome="SKIPPED",
                    reason="UNAFFORDABLE",
                )
            )
            return None

        # task resolution
        if obj.get("reservationTypeName") == "RIGHT SHARE":
            session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=session.batch_id,
                    user_identifier=user_id,
                    step="RESOLVE",
                    action="RIGHT_SHARE_TASK",
                    target=company_id,
                    outcome="OK",
                    reason=None,
                )
            )
            return RightShareTask(session)

        if obj.get("reservationTypeName") == "FOREIGN EMPLOYMENT":
            session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=session.batch_id,
                    user_identifier=user_id,
                    step="RESOLVE",
                    action="FOREIGN_EMPLOYMENT",
                    target=company_id,
                    outcome="SKIPPED",
                    reason="NOT_SUPPORTED",
                )
            )
            return None

        if obj.get("shareTypeName") == "IPO":
            session.execution_logs.append(
                ExecutionLog(
                    timestamp=datetime.now(),
                    batch_id=session.batch_id,
                    user_identifier=user_id,
                    step="RESOLVE",
                    action="IPO_TASK",
                    target=company_id,
                    outcome="OK",
                    reason=None,
                )
            )
            return IPOTask(session)

        # fallback
        session.execution_logs.append(
            ExecutionLog(
                timestamp=datetime.now(),
                batch_id=session.batch_id,
                user_identifier=user_id,
                step="RESOLVE",
                action="UNKNOWN_TASK_TYPE",
                target=company_id,
                outcome="SKIPPED",
                reason="NO_MATCHING_TASK",
            )
        )
        return None

    @staticmethod
    def _is_account_valid(session, company_id):
        base_path = os.environ["canApply_path"].rstrip("/")
        demat = session.user.demat

        url = f"{base_path}/{company_id}/{demat}"

        resp = session.http.get(path=url)

        return resp.status_code == 202

    @staticmethod
    def _is_affordable(session, company_id):
        company_resp = session.http.get(
            path=f"{os.environ['company_path'].rstrip('/')}/{company_id}"
        ).json()
        # Management Decision - If the share price is less than the default low limit, we will allow the user to apply. Otherwise, we will check if the share price is within the user's price limit.
        # Don't ask everything from user the management forcely determines the lowest price limit to which system works
        # No need to bind it with user session context because it's system level decision and not user level decision. So, we can use the environment variable directly.
        share_per_unit = int(company_resp["sharePerUnit"])
        # reused for the run report (amount, close date): no extra request
        session.company_details_by_id[company_id] = {
            "share_per_unit": share_per_unit,
            "close_date": company_resp.get("maxIssueCloseDateStr") or "-",
        }
        return int(os.environ['default_price_low_limit']) < share_per_unit <= session.user.price_up_limit


class TaskExecutor:
    def __init__(self, session: SessionContext):
        self.session = session

    def execute(self) -> list[dict]:
        """Runs every applicable task and returns one outcome per submitted
        application (skipped issues return nothing, as the run report hides them).
        After an account-level rejection (wrong PIN, invalid CRN) the rest are
        skipped and self.blocked_by holds the reason code."""
        outcomes = []
        objects = self._fetch_objects()
        self.blocked_by = blocked_by = None  # account-level rejection code; no more submissions this run
        for obj in objects:
            if blocked_by:
                self.session.execution_logs.append(
                    ExecutionLog(
                        timestamp=datetime.now(),
                        batch_id=self.session.batch_id,
                        user_identifier=self.session.user.username if self.session.user else None,
                        step="APPLY",
                        action="ACCOUNT_BLOCKED",
                        target=obj.get("companyShareId"),
                        outcome="SKIPPED",
                        reason=blocked_by,
                    )
                )
                continue
            task = TaskFactory.resolve(obj, self.session)
            if not task:
                continue
            try:
                submitted_ok, note = task.execute(obj)
            except Exception as e:
                # keep earlier outcomes; a timeout may still have gone through, so don't claim it failed outright
                self.session.execution_logs.append(
                    ExecutionLog(
                        timestamp=datetime.now(),
                        batch_id=self.session.batch_id,
                        user_identifier=self.session.user.username if self.session.user else None,
                        step="APPLY",
                        action="EXECUTE_TASK",
                        target=obj.get("companyShareId"),
                        outcome="FAILED",
                        reason=type(e).__name__,
                    )
                )
                submitted_ok, note = False, "Not confirmed, check MeroShare"
            if task.rejection in ACCOUNT_LEVEL_REJECTIONS:
                self.blocked_by = blocked_by = task.rejection
            if submitted_ok:
                result = "reapplied" if obj.get("action") == "reapply" else "applied"
            else:
                result = "failed"
            units = self.session.user.kitta or 0
            company_details = self.session.company_details_by_id.get(obj["companyShareId"], {})
            share_per_unit = company_details.get("share_per_unit", 0)
            outcomes.append({
                "company": obj.get("companyName") or obj.get("scrip") or str(obj["companyShareId"]),
                "issue_type": "Right share" if isinstance(task, RightShareTask) else "IPO",
                "units": units,
                "amount": units * share_per_unit,
                "result": result,
                "note": note,
                "close_date": company_details.get("close_date", "-"),
                "rejection": task.rejection,
            })
        return outcomes

    def _fetch_objects(self):
        applicable_payload = {
            "filterFieldParams": [
                {"key": "companyIssue.companyISIN.script", "alias": "Scrip"},
                {
                    "key": "companyIssue.companyISIN.company.name",
                    "alias": "Company Name",
                },
                {
                    "key": "companyIssue.assignedToClient.name",
                    "value": "",
                    "alias": "Issue Manager",
                },
            ],
            "page": 1,
            "size": 10,
            "searchRoleViewConstants": "VIEW_APPLICABLE_SHARE",
            "filterDateParams": [
                {"key": "minIssueOpenDate", "condition": "", "alias": "", "value": ""},
                {"key": "maxIssueCloseDate", "condition": "", "alias": "", "value": ""},
            ],
        }
        applicableIssue = self.session.http.post(
            path=os.environ["applicable_path"], json=applicable_payload
        )
        return applicableIssue.json()["object"]


# =========================
# Application runner
# =========================


# login result -> run report status for accounts that stop at login
REPORT_STATUS_BY_LOGIN_RESULT = {
    LoginResult.INVALID: "invalid",
    LoginResult.EXPIRED: "expired",
    LoginResult.IMMATURE: "immature",
}


def _masked_account_label(account_name, username) -> str:
    """For console/CI output only (CI logs may be public). Name: first 4 chars + "***"
    (shorter names as-is). Username: "****" + last 2. Missing values stay blank."""
    name = str(account_name or "").strip()
    name_part = f"{name[:4]}***" if len(name) >= 4 else name
    username = str(username or "").strip()
    username_part = f"(****{username[-2:]})" if username else ""
    return " ".join(part for part in (name_part, username_part) if part)


def _log_notify(session: SessionContext, action: str, target, outcome: str):
    # outcome is a short status string ("sent", "skipped:no_recipient", ...); never an address
    session.execution_logs.append(
        ExecutionLog(
            timestamp=datetime.now(),
            batch_id=session.batch_id,
            user_identifier=None,
            step="NOTIFY",
            action=action,
            target=str(target) if target is not None else None,
            outcome="OK" if outcome == "sent" else ("FAILED" if outcome == "failed" else "SKIPPED"),
            reason=outcome,
        )
    )


def _process_account(user: dict, report: HostReport, session: SessionContext,
                     login_service: LoginService, pw_handler: PasswordChangeHandler,
                     batch: BatchLog):
    """One service account: login -> (forced pw recovery) -> apply, recording
    exactly one outcome in the host's run report. Never raises, so one
    account's failure can't stop the others."""
    account_name = user.get("User") or user.get("Username")
    username = user.get("Username")
    report.account_checked(account_name, username)
    try:
        result = login_service.login(user)
        if result == LoginResult.FORCE_PW_CHANGE:
            result = pw_handler.recover_login(user)
            if result == LoginResult.PASSWORD_STUCK:
                # paused: the user must reset their MeroShare password (policy.md 3.4)
                print(f"Account left on temporary password: {_masked_account_label(user.get('User'), username)}")
                report.password_reset_stuck(account_name, username)
                batch.users_failed += 1
                return
            if result == LoginResult.SUCCESS:
                report.password_refreshed(account_name, username)

        if result != LoginResult.SUCCESS:
            # INVALID / EXPIRED / IMMATURE (also when returned by the recovery's final login)
            report.login_problem(account_name, username, REPORT_STATUS_BY_LOGIN_RESULT.get(result, "invalid"))
            batch.users_failed += 1
            return

        executor = TaskExecutor(session)
        for outcome in executor.execute():
            report.add_issue(outcome["company"], outcome["issue_type"], closes=outcome["close_date"])
            if outcome["rejection"] in ACCOUNT_LEVEL_REJECTIONS:
                continue  # shown once as the account's status (Wrong PIN / Invalid CRN), not per issue
            report.application(account_name, username, outcome["company"], outcome["issue_type"],
                               outcome["units"], outcome["amount"], outcome["result"], note=outcome["note"])
        login_service.logout()
        if executor.blocked_by:
            report.apply_blocked(account_name, username, REPORT_STATUS_BY_REJECTION[executor.blocked_by])
            batch.users_failed += 1
        else:
            batch.users_processed += 1

    except Exception as e:
        # timeout, raise_for_status, unexpected response shape...: report it and move on
        session.execution_logs.append(
            ExecutionLog(
                timestamp=datetime.now(),
                batch_id=session.batch_id,
                user_identifier=username,
                step="RUNNER",
                action="PROCESS_ACCOUNT",
                target=None,
                outcome="FAILED",
                reason=type(e).__name__,
            )
        )
        print(f"Account not checked due to {type(e).__name__}: {_masked_account_label(user.get('User'), username)}")
        report.login_problem(account_name, username, "run_error")
        batch.users_failed += 1
        try:
            login_service.logout()
        except Exception:
            session.clear()


def run():
    gsm = GoogleSheets()
    batch = BatchLog(batch_id=str(uuid.uuid4()), started_at=datetime.now())
    session = SessionContext(batch.batch_id)
    login_service = LoginService(session)
    team_alert = TeamAlert()

    try:
        batch.status = "RUNNING"
        # fail fast before touching any account
        session.key = load_private_key()
        if not os.environ.get("TEMP_PASSWORD"):
            raise RuntimeError("TEMP_PASSWORD is not set")

        root_creds = {
            "ClientId": int(os.environ["root_clientId"]),
            "Password": Secret.from_plain(os.environ["root_password"]),
            "Username": os.environ["root_username"],
        }

        try:
            checker = ProcessingNecessityChecker(root_creds, login_service)
            if not checker.should_process():
                batch.termination_reason = "No objects found."
                batch.status = "SUCCESS"
                return
        finally:
            gsm.flush_execution_logs(session.execution_logs)
            session.execution_logs.clear()

        hosts = gsm.get_hosts_with_accounts()
        batch.total_users = sum(len(accounts) for _, accounts in hosts)
        pw_handler = PasswordChangeHandler(session=session, login_service=login_service)

        for host, accounts in hosts:
            # one run report per ActHost, sent after all of that host's accounts
            report = HostReport(host.get("name") or f"Host {host.get('id')}")
            try:
                for user in accounts:
                    try:
                        _process_account(user, report, session, login_service, pw_handler, batch)
                    finally:
                        gsm.flush_execution_logs(session.execution_logs)
                        session.execution_logs.clear()
            finally:
                # a missing/invalid host email is normal: notify_host returns "skipped:no_recipient"
                _log_notify(session, "HOST_REPORT", host.get("id"), notify_host(host.get("email"), report))
                team_alert.add_host_report(report, host_id=host.get("id"),
                                           host_email=host.get("email"), host_phone=host.get("phone"))
                gsm.flush_execution_logs(session.execution_logs)
                session.execution_logs.clear()

        batch.status = "SUCCESS"
    except Exception as e:
        batch.status = "FAILED"
        batch.termination_reason = str(e)
        raise

    finally:
        # one team alert per batch, even if the batch stopped midway
        _log_notify(session, "TEAM_ALERT", None, notify_team(team_alert))
        try:
            gsm.flush_execution_logs(session.execution_logs)
        finally:
            session.execution_logs.clear()
            batch.finished_at = datetime.now()
            gsm.log_batch(batch)


if __name__ == "__main__":
    run()
