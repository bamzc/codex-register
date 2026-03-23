"""
注册流程引擎
从 main.py 中提取并重构的注册流程
"""

import re
import json
import time
import logging
import secrets
import string
import base64
import urllib.parse
import html
from typing import Optional, Dict, Any, Tuple, Callable
from dataclasses import dataclass
from datetime import datetime

from curl_cffi import requests as cffi_requests

from .oauth import OAuthManager, OAuthStart
from .http_client import OpenAIHTTPClient, HTTPClientError
from ..services import EmailServiceFactory, BaseEmailService, EmailServiceType
from ..database import crud
from ..database.session import get_db
from ..config.constants import (
    OPENAI_API_ENDPOINTS,
    OPENAI_PAGE_TYPES,
    generate_random_user_info,
    OTP_CODE_PATTERN,
    DEFAULT_PASSWORD_LENGTH,
    PASSWORD_CHARSET,
    AccountStatus,
    TaskStatus,
)
from ..config.settings import get_settings


logger = logging.getLogger(__name__)


@dataclass
class RegistrationResult:
    """注册结果"""
    success: bool
    email: str = ""
    password: str = ""  # 注册密码
    account_id: str = ""
    workspace_id: str = ""
    access_token: str = ""
    refresh_token: str = ""
    id_token: str = ""
    session_token: str = ""  # 会话令牌
    error_message: str = ""
    logs: list = None
    metadata: dict = None
    source: str = "register"  # 'register' 或 'login'，区分账号来源

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "success": self.success,
            "email": self.email,
            "password": self.password,
            "account_id": self.account_id,
            "workspace_id": self.workspace_id,
            "access_token": self.access_token[:20] + "..." if self.access_token else "",
            "refresh_token": self.refresh_token[:20] + "..." if self.refresh_token else "",
            "id_token": self.id_token[:20] + "..." if self.id_token else "",
            "session_token": self.session_token[:20] + "..." if self.session_token else "",
            "error_message": self.error_message,
            "logs": self.logs or [],
            "metadata": self.metadata or {},
            "source": self.source,
        }


@dataclass
class SignupFormResult:
    """提交注册表单的结果"""
    success: bool
    page_type: str = ""  # 响应中的 page.type 字段
    is_existing_account: bool = False  # 是否为已注册账号
    response_data: Dict[str, Any] = None  # 完整的响应数据
    error_message: str = ""


class RegistrationEngine:
    """
    注册引擎
    负责协调邮箱服务、OAuth 流程和 OpenAI API 调用
    """

    def __init__(
        self,
        email_service: BaseEmailService,
        proxy_url: Optional[str] = None,
        callback_logger: Optional[Callable[[str], None]] = None,
        task_uuid: Optional[str] = None
    ):
        """
        初始化注册引擎

        Args:
            email_service: 邮箱服务实例
            proxy_url: 代理 URL
            callback_logger: 日志回调函数
            task_uuid: 任务 UUID（用于数据库记录）
        """
        self.email_service = email_service
        self.proxy_url = proxy_url
        self.callback_logger = callback_logger or (lambda msg: logger.info(msg))
        self.task_uuid = task_uuid

        # 创建 HTTP 客户端
        self.http_client = OpenAIHTTPClient(proxy_url=proxy_url)

        # 创建 OAuth 管理器
        settings = get_settings()
        self.oauth_manager = OAuthManager(
            client_id=settings.openai_client_id,
            auth_url=settings.openai_auth_url,
            token_url=settings.openai_token_url,
            redirect_uri=settings.openai_redirect_uri,
            scope=settings.openai_scope,
            proxy_url=proxy_url  # 传递代理配置
        )

        # 状态变量
        self.email: Optional[str] = None
        self.password: Optional[str] = None  # 注册密码
        self.email_info: Optional[Dict[str, Any]] = None
        self.oauth_start: Optional[OAuthStart] = None
        self.session: Optional[cffi_requests.Session] = None
        self.session_token: Optional[str] = None  # 会话令牌
        self.logs: list = []
        self._otp_sent_at: Optional[float] = None  # OTP 发送时间戳
        self._is_existing_account: bool = False  # 是否为已注册账号（用于自动登录）
        self._post_create_page_type: str = ""
        self._post_create_continue_url: str = ""
        self.device_id: Optional[str] = None

    def _log(self, message: str, level: str = "info"):
        """记录日志"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        log_message = f"[{timestamp}] {message}"

        # 添加到日志列表
        self.logs.append(log_message)

        # 调用回调函数
        if self.callback_logger:
            self.callback_logger(log_message)

        # 记录到数据库（如果有关联任务）
        if self.task_uuid:
            try:
                with get_db() as db:
                    crud.append_task_log(db, self.task_uuid, log_message)
            except Exception as e:
                logger.warning(f"记录任务日志失败: {e}")

        # 根据级别记录到日志系统
        if level == "error":
            logger.error(message)
        elif level == "warning":
            logger.warning(message)
        else:
            logger.info(message)

    def _generate_password(self, length: int = DEFAULT_PASSWORD_LENGTH) -> str:
        """生成随机密码"""
        return ''.join(secrets.choice(PASSWORD_CHARSET) for _ in range(length))

    def _check_ip_location(self) -> Tuple[bool, Optional[str]]:
        """检查 IP 地理位置"""
        try:
            return self.http_client.check_ip_location()
        except Exception as e:
            self._log(f"检查 IP 地理位置失败: {e}", "error")
            return False, None

    def _create_email(self) -> bool:
        """创建邮箱"""
        try:
            self._log(f"正在创建 {self.email_service.service_type.value} 邮箱...")
            self.email_info = self.email_service.create_email()

            if not self.email_info or "email" not in self.email_info:
                self._log("创建邮箱失败: 返回信息不完整", "error")
                return False

            self.email = self.email_info["email"]
            self._log(f"成功创建邮箱: {self.email}")
            return True

        except Exception as e:
            self._log(f"创建邮箱失败: {e}", "error")
            return False

    def _start_oauth(self) -> bool:
        """开始 OAuth 流程"""
        try:
            self._log("开始 OAuth 授权流程...")
            self.oauth_start = self.oauth_manager.start_oauth()
            self._log(f"OAuth URL 已生成: {self.oauth_start.auth_url[:80]}...")
            return True
        except Exception as e:
            self._log(f"生成 OAuth URL 失败: {e}", "error")
            return False

    def _init_session(self) -> bool:
        """初始化会话"""
        try:
            self.session = self.http_client.session
            return True
        except Exception as e:
            self._log(f"初始化会话失败: {e}", "error")
            return False

    def _get_device_id(self) -> Optional[str]:
        """获取 Device ID"""
        try:
            if not self.oauth_start:
                return None

            response = self.session.get(
                self.oauth_start.auth_url,
                timeout=15
            )
            did = self.session.cookies.get("oai-did")
            self.device_id = did
            self._log(f"Device ID: {did}")
            return did

        except Exception as e:
            self._log(f"获取 Device ID 失败: {e}", "error")
            return None

    def _build_sentinel_header(self, did: str, flow: str = "authorize_continue") -> Optional[str]:
        """构建 Sentinel 请求头"""
        try:
            sen_req_body = json.dumps({
                "p": "",
                "id": did,
                "flow": flow,
            }, separators=(",", ":"))

            response = self.http_client.post(
                OPENAI_API_ENDPOINTS["sentinel"],
                headers={
                    "origin": "https://sentinel.openai.com",
                    "referer": "https://sentinel.openai.com/backend-api/sentinel/frame.html?sv=20260219f9f6",
                    "content-type": "text/plain;charset=UTF-8",
                },
                data=sen_req_body,
            )

            if response.status_code == 200:
                sen_token = response.json().get("token")
                if not sen_token:
                    self._log(f"Sentinel token 响应为空，flow={flow}", "warning")
                    return None

                sentinel_header = json.dumps({
                    "p": "",
                    "t": "",
                    "c": sen_token,
                    "id": did,
                    "flow": flow,
                }, separators=(",", ":"))
                self._log(f"Sentinel token 获取成功，flow={flow}")
                return sentinel_header
            else:
                self._log(f"Sentinel 检查失败: {response.status_code}, flow={flow}", "warning")
                return None

        except Exception as e:
            self._log(f"Sentinel 检查异常: {e}, flow={flow}", "warning")
            return None

    def _check_sentinel(self, did: str) -> Optional[str]:
        """检查 Sentinel 拦截"""
        return self._build_sentinel_header(did, "authorize_continue")

    def _submit_signup_form(self, did: str, sen_token: Optional[str]) -> SignupFormResult:
        """
        提交注册表单

        Returns:
            SignupFormResult: 提交结果，包含账号状态判断
        """
        try:
            signup_body = f'{{"username":{{"value":"{self.email}","kind":"email"}},"screen_hint":"signup"}}'

            headers = {
                "referer": "https://auth.openai.com/create-account",
                "accept": "application/json",
                "content-type": "application/json",
            }

            if sen_token:
                headers["openai-sentinel-token"] = sen_token

            response = self.session.post(
                OPENAI_API_ENDPOINTS["signup"],
                headers=headers,
                data=signup_body,
            )

            self._log(f"提交注册表单状态: {response.status_code}")

            if response.status_code != 200:
                return SignupFormResult(
                    success=False,
                    error_message=f"HTTP {response.status_code}: {response.text[:200]}"
                )

            # 解析响应判断账号状态
            try:
                response_data = response.json()
                page_type = response_data.get("page", {}).get("type", "")
                self._log(f"响应页面类型: {page_type}")

                # 判断是否为已注册账号
                is_existing = page_type == OPENAI_PAGE_TYPES["EMAIL_OTP_VERIFICATION"]

                if is_existing:
                    self._log(f"检测到已注册账号，将自动切换到登录流程")
                    self._is_existing_account = True

                return SignupFormResult(
                    success=True,
                    page_type=page_type,
                    is_existing_account=is_existing,
                    response_data=response_data
                )

            except Exception as parse_error:
                self._log(f"解析响应失败: {parse_error}", "warning")
                # 无法解析，默认成功
                return SignupFormResult(success=True)

        except Exception as e:
            self._log(f"提交注册表单失败: {e}", "error")
            return SignupFormResult(success=False, error_message=str(e))

    def _register_password(self) -> Tuple[bool, Optional[str]]:
        """注册密码"""
        try:
            # 生成密码
            password = self._generate_password()
            self.password = password  # 保存密码到实例变量
            self._log(f"生成密码: {password}")

            # 提交密码注册
            register_body = json.dumps({
                "password": password,
                "username": self.email
            })

            response = self.session.post(
                OPENAI_API_ENDPOINTS["register"],
                headers={
                    "referer": "https://auth.openai.com/create-account/password",
                    "accept": "application/json",
                    "content-type": "application/json",
                },
                data=register_body,
            )

            self._log(f"提交密码状态: {response.status_code}")

            if response.status_code != 200:
                error_text = response.text[:500]
                self._log(f"密码注册失败: {error_text}", "warning")

                # 解析错误信息，判断是否是邮箱已注册
                try:
                    error_json = response.json()
                    error_msg = error_json.get("error", {}).get("message", "")
                    error_code = error_json.get("error", {}).get("code", "")

                    # 检测邮箱已注册的情况
                    if "already" in error_msg.lower() or "exists" in error_msg.lower() or error_code == "user_exists":
                        self._log(f"邮箱 {self.email} 可能已在 OpenAI 注册过", "error")
                        # 标记此邮箱为已注册状态
                        self._mark_email_as_registered()
                except Exception:
                    pass

                return False, None

            return True, password

        except Exception as e:
            self._log(f"密码注册失败: {e}", "error")
            return False, None

    def _mark_email_as_registered(self):
        """标记邮箱为已注册状态（用于防止重复尝试）"""
        try:
            with get_db() as db:
                # 检查是否已存在该邮箱的记录
                existing = crud.get_account_by_email(db, self.email)
                if not existing:
                    # 创建一个失败记录，标记该邮箱已注册过
                    crud.create_account(
                        db,
                        email=self.email,
                        password="",  # 空密码表示未成功注册
                        email_service=self.email_service.service_type.value,
                        email_service_id=self.email_info.get("service_id") if self.email_info else None,
                        status="failed",
                        extra_data={"register_failed_reason": "email_already_registered_on_openai"}
                    )
                    self._log(f"已在数据库中标记邮箱 {self.email} 为已注册状态")
        except Exception as e:
            logger.warning(f"标记邮箱状态失败: {e}")

    def _send_verification_code(self) -> bool:
        """发送验证码"""
        try:
            # 记录发送时间戳
            self._otp_sent_at = time.time()

            response = self.session.get(
                OPENAI_API_ENDPOINTS["send_otp"],
                headers={
                    "referer": "https://auth.openai.com/create-account/password",
                    "accept": "application/json",
                },
            )

            self._log(f"验证码发送状态: {response.status_code}")
            return response.status_code == 200

        except Exception as e:
            self._log(f"发送验证码失败: {e}", "error")
            return False

    def _get_verification_code(self) -> Optional[str]:
        """获取验证码"""
        try:
            self._log(f"正在等待邮箱 {self.email} 的验证码...")

            email_id = self.email_info.get("service_id") if self.email_info else None
            code = self.email_service.get_verification_code(
                email=self.email,
                email_id=email_id,
                timeout=120,
                pattern=OTP_CODE_PATTERN,
                otp_sent_at=self._otp_sent_at,
            )

            if code:
                self._log(f"成功获取验证码: {code}")
                return code
            else:
                self._log("等待验证码超时", "error")
                return None

        except Exception as e:
            self._log(f"获取验证码失败: {e}", "error")
            return None

    def _validate_verification_code(self, code: str) -> bool:
        """验证验证码"""
        try:
            code_body = f'{{"code":"{code}"}}'

            response = self.session.post(
                OPENAI_API_ENDPOINTS["validate_otp"],
                headers={
                    "referer": "https://auth.openai.com/email-verification",
                    "accept": "application/json",
                    "content-type": "application/json",
                },
                data=code_body,
            )

            self._log(f"验证码校验状态: {response.status_code}")
            return response.status_code == 200

        except Exception as e:
            self._log(f"验证验证码失败: {e}", "error")
            return False

    def _create_user_account(self) -> bool:
        """创建用户账户"""
        try:
            user_info = generate_random_user_info()
            self._log(f"生成用户信息: {user_info['name']}, 生日: {user_info['birthdate']}")
            create_account_body = json.dumps(user_info)

            headers = {
                "referer": "https://auth.openai.com/about-you",
                "accept": "application/json",
                "content-type": "application/json",
            }

            if self.device_id:
                create_account_sentinel = self._build_sentinel_header(self.device_id, "create_account")
                if create_account_sentinel:
                    headers["openai-sentinel-token"] = create_account_sentinel
                else:
                    self._log("create_account 未获取到 Sentinel token，继续尝试请求", "warning")

            response = self.session.post(
                OPENAI_API_ENDPOINTS["create_account"],
                headers=headers,
                data=create_account_body,
            )

            self._log(f"账户创建状态: {response.status_code}")

            if response.status_code != 200:
                self._log(f"账户创建失败: {response.text[:200]}", "warning")
                return False

            try:
                response_data = response.json()
                page_type = str((response_data.get("page") or {}).get("type") or "").strip()
                self._post_create_page_type = page_type
                if page_type:
                    self._log(f"创建账户响应页面类型: {page_type}")

                continue_url = str(response_data.get("continue_url") or response_data.get("redirect_url") or "").strip()
                self._post_create_continue_url = continue_url
                if continue_url:
                    self._log(f"创建账户响应继续 URL: {continue_url[:120]}...", "warning")

                if page_type == "add_phone":
                    self._log("当前账号被要求补充手机号验证，无法继续 OAuth 授权", "error")
                    return False
            except Exception:
                pass

            session_cookie = self.session.cookies.get("__Secure-next-auth.session-token")
            auth_session_cookie = self.session.cookies.get("oai-client-auth-session")
            state_cookies = []
            for cookie in self.session.cookies.jar:
                name = getattr(cookie, "name", "")
                if any(key in name.lower() for key in ("auth", "session", "token", "csrf")):
                    state_cookies.append(name)

            self._log(
                f"当前关键 Cookie: session_token={'有' if session_cookie else '无'}, "
                f"auth_session={'有' if auth_session_cookie else '无'}, "
                f"cookies={','.join(sorted(set(state_cookies)))[:200]}",
                "warning",
            )

            return True

        except Exception as e:
            self._log(f"创建账户失败: {e}", "error")
            return False

    def _decode_base64_json(self, raw: str) -> Optional[Dict[str, Any]]:
        """解码 Base64 JSON 数据"""
        value = (raw or "").strip()
        if not value:
            return None

        try:
            pad = "=" * ((4 - (len(value) % 4)) % 4)
            decoded = base64.urlsafe_b64decode((value + pad).encode("ascii"))
            return json.loads(decoded.decode("utf-8"))
        except Exception:
            return None

    def _extract_workspace_id_from_data(self, data: Any) -> Optional[str]:
        """从任意响应数据中提取 Workspace ID"""
        if isinstance(data, dict):
            workspaces = data.get("workspaces")
            if isinstance(workspaces, list):
                for workspace in workspaces:
                    if not isinstance(workspace, dict):
                        continue
                    workspace_id = str(
                        workspace.get("id")
                        or workspace.get("workspace_id")
                        or workspace.get("workspaceId")
                        or ""
                    ).strip()
                    if workspace_id:
                        return workspace_id

            for key in ("workspace", "current_workspace", "currentWorkspace", "default_workspace"):
                workspace = data.get(key)
                if isinstance(workspace, dict):
                    workspace_id = str(
                        workspace.get("id")
                        or workspace.get("workspace_id")
                        or workspace.get("workspaceId")
                        or ""
                    ).strip()
                    if workspace_id:
                        return workspace_id

            for value in data.values():
                workspace_id = self._extract_workspace_id_from_data(value)
                if workspace_id:
                    return workspace_id

        if isinstance(data, list):
            for item in data:
                workspace_id = self._extract_workspace_id_from_data(item)
                if workspace_id:
                    return workspace_id

        return None

    def _get_workspace_id_from_auth_cookie(self) -> Optional[str]:
        """从授权 Cookie 中提取 Workspace ID"""
        cookie_names = [
            "oai-client-auth-session",
            "oai-client-auth",
        ]

        for cookie_name in cookie_names:
            auth_cookie = self.session.cookies.get(cookie_name)
            if not auth_cookie:
                continue

            raw_cookie = urllib.parse.unquote(auth_cookie)
            candidates = [raw_cookie]

            segments = raw_cookie.split(".")
            if len(segments) >= 2:
                candidates.extend([segments[1], segments[0]])
            else:
                candidates.extend(segments)

            for candidate in candidates:
                parsed = None

                if candidate.startswith("{") and candidate.endswith("}"):
                    try:
                        parsed = json.loads(candidate)
                    except Exception:
                        parsed = None
                else:
                    parsed = self._decode_base64_json(candidate)

                workspace_id = self._extract_workspace_id_from_data(parsed)
                if workspace_id:
                    self._log(f"通过 Cookie {cookie_name} 获取 Workspace ID: {workspace_id}")
                    return workspace_id

            self._log(f"Cookie {cookie_name} 存在，但未解析出 Workspace ID", "warning")

        return None

    def _get_workspace_id_from_session_api(self) -> Optional[str]:
        """从 Session 接口提取 Workspace ID"""
        session_urls = [
            "https://chatgpt.com/api/auth/session",
            "https://chat.openai.com/api/auth/session",
        ]

        for session_url in session_urls:
            try:
                response = self.session.get(
                    session_url,
                    headers={
                        "accept": "application/json",
                        "referer": "https://chatgpt.com/",
                    },
                    timeout=15,
                )
            except Exception as e:
                self._log(f"请求 Session 接口失败: {session_url}, {e}", "warning")
                continue

            if response.status_code != 200:
                self._log(f"Session 接口返回异常: {session_url}, HTTP {response.status_code}", "warning")
                continue

            try:
                session_data = response.json()
            except Exception as e:
                self._log(f"解析 Session 响应失败: {session_url}, {e}", "warning")
                continue

            workspace_id = self._extract_workspace_id_from_data(session_data)
            if workspace_id:
                self._log(f"通过 Session 接口获取 Workspace ID: {workspace_id}")
                return workspace_id

            self._log(f"Session 接口未返回 Workspace ID: {session_url}", "warning")

        return None

    def _get_workspace_id(self) -> Optional[str]:
        """获取 Workspace ID"""
        try:
            workspace_id = self._get_workspace_id_from_auth_cookie()
            if workspace_id:
                return workspace_id

            self._log("授权 Cookie 中未找到 Workspace ID，尝试从 Session 接口获取", "warning")
            workspace_id = self._get_workspace_id_from_session_api()
            if workspace_id:
                return workspace_id

            self._log("授权 Cookie 和 Session 接口都没有返回 Workspace ID", "error")
            return None

        except Exception as e:
            self._log(f"获取 Workspace ID 失败: {e}", "error")
            return None

    def _select_workspace(self, workspace_id: str) -> Optional[str]:
        """选择 Workspace"""
        try:
            select_body = f'{{"workspace_id":"{workspace_id}"}}'

            response = self.session.post(
                OPENAI_API_ENDPOINTS["select_workspace"],
                headers={
                    "referer": "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
                    "content-type": "application/json",
                },
                data=select_body,
            )

            if response.status_code != 200:
                self._log(f"选择 workspace 失败: {response.status_code}", "error")
                self._log(f"响应: {response.text[:200]}", "warning")
                return None

            continue_url = str((response.json() or {}).get("continue_url") or "").strip()
            if not continue_url:
                self._log("workspace/select 响应里缺少 continue_url", "error")
                return None

            self._log(f"Continue URL: {continue_url[:100]}...")
            return continue_url

        except Exception as e:
            self._log(f"选择 Workspace 失败: {e}", "error")
            return None

    def _try_find_callback_url_without_workspace(self) -> Optional[str]:
        """在没有 Workspace ID 时直接尝试继续 OAuth 流程"""
        candidate_urls = []

        if self.oauth_start and self.oauth_start.auth_url:
            candidate_urls.append(self.oauth_start.auth_url)

        candidate_urls.extend([
            "https://auth.openai.com/sign-in-with-chatgpt/codex/consent",
            "https://auth.openai.com/sign-in-with-chatgpt/consent",
        ])

        seen = set()
        for candidate_url in candidate_urls:
            if not candidate_url or candidate_url in seen:
                continue
            seen.add(candidate_url)

            self._log(f"尝试绕过 Workspace 直接继续 OAuth: {candidate_url[:100]}...", "warning")
            callback_url = self._follow_redirects(candidate_url)
            if callback_url:
                self._log("已绕过 Workspace 选择，直接获取到 OAuth 回调 URL", "warning")
                return callback_url

        return None

    def _extract_callback_url_from_html(self, html_text: str, base_url: str) -> Optional[str]:
        """从 HTML 内容中提取 OAuth 回调 URL"""
        content = html.unescape(html_text or "")
        if not content:
            return None

        callback_patterns = [
            r'https?://localhost:1455/auth/callback[^"\'<\s]+',
            r'http://localhost/[^"\'<\s]*code=[^"\'<\s]+',
            r'https?://[^"\'<\s]+code=[^"\'<\s]+state=[^"\'<\s]+',
            r'(?:(?:href|action)\s*=\s*["\'])([^"\']*code=[^"\']*state=[^"\']*)(?:["\'])',
            r'window\.location(?:\.href)?\s*=\s*["\']([^"\']*code=[^"\']*state=[^"\']*)["\']',
            r'location\.replace\(\s*["\']([^"\']*code=[^"\']*state=[^"\']*)["\']\s*\)',
        ]

        for pattern in callback_patterns:
            match = re.search(pattern, content, re.IGNORECASE)
            if not match:
                continue

            candidate = match.group(1) if match.lastindex else match.group(0)
            candidate = urllib.parse.urljoin(base_url, candidate)
            if "code=" in candidate and "state=" in candidate:
                return candidate

        return None

    def _extract_continue_url_from_html(self, html_text: str, base_url: str) -> Optional[str]:
        """从 HTML 内容中提取继续授权的 URL"""
        content = html.unescape(html_text or "")
        if not content:
            return None

        continue_patterns = [
            r'(?:(?:href|action)\s*=\s*["\'])([^"\']*(?:continue|consent|authorize|callback|oauth)[^"\']*)(?:["\'])',
            r'window\.location(?:\.href)?\s*=\s*["\']([^"\']*(?:continue|consent|authorize|callback|oauth)[^"\']*)["\']',
            r'location\.replace\(\s*["\']([^"\']*(?:continue|consent|authorize|callback|oauth)[^"\']*)["\']\s*\)',
            r'"continue_url"\s*:\s*"([^"]+)"',
            r'"url"\s*:\s*"([^"]*(?:continue|consent|authorize|callback|oauth)[^"]*)"',
        ]

        for pattern in continue_patterns:
            for match in re.finditer(pattern, content, re.IGNORECASE):
                candidate = match.group(1) if match.lastindex else match.group(0)
                candidate = html.unescape(candidate).replace("\\u002F", "/").replace("\\/", "/")
                candidate = urllib.parse.urljoin(base_url, candidate)
                if candidate.startswith("http"):
                    return candidate

        return None

    def _extract_hidden_form_request(self, html_text: str, base_url: str) -> Optional[Tuple[str, Dict[str, str]]]:
        """提取 HTML 中的隐藏表单提交信息"""
        content = html_text or ""
        form_match = re.search(
            r"<form[^>]*action=[\"']([^\"']+)[\"'][^>]*method=[\"']?post[\"']?[^>]*>(.*?)</form>",
            content,
            re.IGNORECASE | re.DOTALL,
        )
        if not form_match:
            form_match = re.search(
                r"<form[^>]*method=[\"']?post[\"']?[^>]*action=[\"']([^\"']+)[\"'][^>]*>(.*?)</form>",
                content,
                re.IGNORECASE | re.DOTALL,
            )
        if not form_match:
            return None

        action = urllib.parse.urljoin(base_url, html.unescape(form_match.group(1)))
        form_body = form_match.group(2)
        inputs = re.findall(
            r"<input[^>]*type=[\"']hidden[\"'][^>]*name=[\"']([^\"']+)[\"'][^>]*value=[\"']([^\"']*)[\"'][^>]*>",
            form_body,
            re.IGNORECASE | re.DOTALL,
        )
        if not inputs:
            inputs = re.findall(
                r"<input[^>]*name=[\"']([^\"']+)[\"'][^>]*value=[\"']([^\"']*)[\"'][^>]*type=[\"']hidden[\"'][^>]*>",
                form_body,
                re.IGNORECASE | re.DOTALL,
            )

        data = {html.unescape(name): html.unescape(value) for name, value in inputs}
        return action, data

    def _submit_hidden_form(self, action_url: str, form_data: Dict[str, str]) -> Optional[str]:
        """提交隐藏表单并继续跟随重定向"""
        try:
            self._log(f"检测到隐藏表单，准备提交: {action_url[:100]}...", "warning")
            response = self.session.post(
                action_url,
                headers={
                    "content-type": "application/x-www-form-urlencoded",
                    "referer": action_url,
                },
                data=form_data,
                allow_redirects=False,
                timeout=15,
            )

            location = response.headers.get("Location") or ""
            if location:
                next_url = urllib.parse.urljoin(action_url, location)
                self._log(f"隐藏表单提交后跳转到: {next_url[:100]}...", "warning")
                return self._follow_redirects(next_url)

            callback_url = self._extract_callback_url_from_html(response.text, action_url)
            if callback_url:
                self._log(f"隐藏表单响应中提取到回调 URL: {callback_url[:100]}...", "warning")
                return callback_url

            continue_url = self._extract_continue_url_from_html(response.text, action_url)
            if continue_url and continue_url != action_url:
                self._log(f"隐藏表单响应中提取到继续 URL: {continue_url[:100]}...", "warning")
                return self._follow_redirects(continue_url)

            return None
        except Exception as e:
            self._log(f"提交隐藏表单失败: {e}", "warning")
            return None

    def _log_oauth_page_debug(self, response: Any, current_url: str):
        """记录 OAuth 页面调试信息"""
        try:
            body = response.text or ""
            title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
            title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else ""

            snippet = re.sub(r"\s+", " ", body[:500]).strip()
            final_url = getattr(response, "url", "") or current_url

            if title:
                self._log(f"OAuth 页面标题: {title}", "warning")
            self._log(f"OAuth 页面 URL: {str(final_url)[:120]}", "warning")
            if snippet:
                self._log(f"OAuth 页面片段: {snippet[:200]}", "warning")

            form_match = re.search(r"<form[^>]*action=[\"']([^\"']+)[\"']", body, re.IGNORECASE)
            if form_match:
                self._log(f"OAuth 页面表单 action: {form_match.group(1)[:120]}", "warning")

            continue_url = self._extract_continue_url_from_html(body, current_url)
            if continue_url:
                self._log(f"OAuth 页面继续 URL: {continue_url[:120]}", "warning")
        except Exception as e:
            self._log(f"记录 OAuth 页面调试信息失败: {e}", "warning")

    def _follow_redirects(self, start_url: str) -> Optional[str]:
        """跟随重定向链，寻找回调 URL"""
        try:
            current_url = start_url
            max_redirects = 6

            for i in range(max_redirects):
                self._log(f"重定向 {i+1}/{max_redirects}: {current_url[:100]}...")

                response = self.session.get(
                    current_url,
                    allow_redirects=False,
                    timeout=15
                )

                location = response.headers.get("Location") or ""

                # 如果不是重定向状态码，停止
                if response.status_code not in [301, 302, 303, 307, 308]:
                    callback_url = self._extract_callback_url_from_html(response.text, current_url)
                    if callback_url:
                        self._log(f"从 HTML 页面提取到回调 URL: {callback_url[:100]}...")
                        return callback_url

                    hidden_form = self._extract_hidden_form_request(response.text, current_url)
                    if hidden_form:
                        form_action, form_data = hidden_form
                        callback_url = self._submit_hidden_form(form_action, form_data)
                        if callback_url:
                            return callback_url

                    continue_url = self._extract_continue_url_from_html(response.text, current_url)
                    if continue_url and continue_url != current_url:
                        self._log(f"从 HTML 页面提取到继续 URL: {continue_url[:100]}...", "warning")
                        return self._follow_redirects(continue_url)

                    self._log_oauth_page_debug(response, current_url)
                    self._log(f"非重定向状态码: {response.status_code}")
                    break

                if not location:
                    self._log("重定向响应缺少 Location 头")
                    break

                # 构建下一个 URL
                import urllib.parse
                next_url = urllib.parse.urljoin(current_url, location)

                # 检查是否包含回调参数
                if "code=" in next_url and "state=" in next_url:
                    self._log(f"找到回调 URL: {next_url[:100]}...")
                    return next_url

                current_url = next_url

            self._log("未能在重定向链中找到回调 URL", "error")
            return None

        except Exception as e:
            self._log(f"跟随重定向失败: {e}", "error")
            return None

    def _handle_oauth_callback(self, callback_url: str) -> Optional[Dict[str, Any]]:
        """处理 OAuth 回调"""
        try:
            if not self.oauth_start:
                self._log("OAuth 流程未初始化", "error")
                return None

            self._log("处理 OAuth 回调...")
            token_info = self.oauth_manager.handle_callback(
                callback_url=callback_url,
                expected_state=self.oauth_start.state,
                code_verifier=self.oauth_start.code_verifier
            )

            self._log("OAuth 授权成功")
            return token_info

        except Exception as e:
            self._log(f"处理 OAuth 回调失败: {e}", "error")
            return None

    def run(self) -> RegistrationResult:
        """
        执行完整的注册流程

        支持已注册账号自动登录：
        - 如果检测到邮箱已注册，自动切换到登录流程
        - 已注册账号跳过：设置密码、发送验证码、创建用户账户
        - 共用步骤：获取验证码、验证验证码、Workspace 和 OAuth 回调

        Returns:
            RegistrationResult: 注册结果
        """
        result = RegistrationResult(success=False, logs=self.logs)

        try:
            self._log("=" * 60)
            self._log("开始注册流程")
            self._log("=" * 60)

            # 1. 检查 IP 地理位置
            self._log("1. 检查 IP 地理位置...")
            ip_ok, location = self._check_ip_location()
            if not ip_ok:
                result.error_message = f"IP 地理位置不支持: {location}"
                self._log(f"IP 检查失败: {location}", "error")
                return result

            self._log(f"IP 位置: {location}")

            # 2. 创建邮箱
            self._log("2. 创建邮箱...")
            if not self._create_email():
                result.error_message = "创建邮箱失败"
                return result

            result.email = self.email

            # 3. 初始化会话
            self._log("3. 初始化会话...")
            if not self._init_session():
                result.error_message = "初始化会话失败"
                return result

            # 4. 开始 OAuth 流程
            self._log("4. 开始 OAuth 授权流程...")
            if not self._start_oauth():
                result.error_message = "开始 OAuth 流程失败"
                return result

            # 5. 获取 Device ID
            self._log("5. 获取 Device ID...")
            did = self._get_device_id()
            if not did:
                result.error_message = "获取 Device ID 失败"
                return result

            # 6. 检查 Sentinel 拦截
            self._log("6. 检查 Sentinel 拦截...")
            sen_token = self._check_sentinel(did)
            if sen_token:
                self._log("Sentinel 检查通过")
            else:
                self._log("Sentinel 检查失败或未启用", "warning")

            # 7. 提交注册表单 + 解析响应判断账号状态
            self._log("7. 提交注册表单...")
            signup_result = self._submit_signup_form(did, sen_token)
            if not signup_result.success:
                result.error_message = f"提交注册表单失败: {signup_result.error_message}"
                return result

            # 8. [已注册账号跳过] 注册密码
            if self._is_existing_account:
                self._log("8. [已注册账号] 跳过密码设置，OTP 已自动发送")
            else:
                self._log("8. 注册密码...")
                password_ok, password = self._register_password()
                if not password_ok:
                    result.error_message = "注册密码失败"
                    return result

            # 9. [已注册账号跳过] 发送验证码
            if self._is_existing_account:
                self._log("9. [已注册账号] 跳过发送验证码，使用自动发送的 OTP")
                # 已注册账号的 OTP 在提交表单时已自动发送，记录时间戳
                self._otp_sent_at = time.time()
            else:
                self._log("9. 发送验证码...")
                if not self._send_verification_code():
                    result.error_message = "发送验证码失败"
                    return result

            # 10. 获取验证码
            self._log("10. 等待验证码...")
            code = self._get_verification_code()
            if not code:
                result.error_message = "获取验证码失败"
                return result

            # 11. 验证验证码
            self._log("11. 验证验证码...")
            if not self._validate_verification_code(code):
                result.error_message = "验证验证码失败"
                return result

            # 12. [已注册账号跳过] 创建用户账户
            if self._is_existing_account:
                self._log("12. [已注册账号] 跳过创建用户账户")
            else:
                self._log("12. 创建用户账户...")
                if not self._create_user_account():
                    if self._post_create_page_type == "add_phone":
                        result.error_message = "OpenAI 要求手机号验证，注册流程被拦截"
                    else:
                        result.error_message = "创建用户账户失败"
                    return result

            # 13. 获取 Workspace ID
            self._log("13. 获取 Workspace ID...")
            workspace_id = self._get_workspace_id()
            callback_url = None
            if workspace_id:
                result.workspace_id = workspace_id

                # 14. 选择 Workspace
                self._log("14. 选择 Workspace...")
                continue_url = self._select_workspace(workspace_id)
                if not continue_url:
                    result.error_message = "选择 Workspace 失败"
                    return result

                # 15. 跟随重定向链
                self._log("15. 跟随重定向链...")
                callback_url = self._follow_redirects(continue_url)
            else:
                self._log("未获取到 Workspace ID，尝试直接继续 OAuth 流程", "warning")
                self._log("14. 跳过 Workspace 选择...")
                self._log("15. 直接跟随 OAuth 重定向链...")
                callback_url = self._try_find_callback_url_without_workspace()

            if not callback_url:
                result.error_message = "获取 OAuth 回调失败"
                return result

            # 16. 处理 OAuth 回调
            self._log("16. 处理 OAuth 回调...")
            token_info = self._handle_oauth_callback(callback_url)
            if not token_info:
                result.error_message = "处理 OAuth 回调失败"
                return result

            # 提取账户信息
            result.account_id = token_info.get("account_id", "")
            result.access_token = token_info.get("access_token", "")
            result.refresh_token = token_info.get("refresh_token", "")
            result.id_token = token_info.get("id_token", "")
            result.password = self.password or ""  # 保存密码（已注册账号为空）

            # 设置来源标记
            result.source = "login" if self._is_existing_account else "register"

            # 尝试获取 session_token 从 cookie
            session_cookie = self.session.cookies.get("__Secure-next-auth.session-token")
            if session_cookie:
                self.session_token = session_cookie
                result.session_token = session_cookie
                self._log(f"获取到 Session Token")

            # 17. 完成
            self._log("=" * 60)
            if self._is_existing_account:
                self._log("登录成功! (已注册账号)")
            else:
                self._log("注册成功!")
            self._log(f"邮箱: {result.email}")
            self._log(f"Account ID: {result.account_id}")
            self._log(f"Workspace ID: {result.workspace_id}")
            self._log("=" * 60)

            result.success = True
            result.metadata = {
                "email_service": self.email_service.service_type.value,
                "proxy_used": self.proxy_url,
                "registered_at": datetime.now().isoformat(),
                "is_existing_account": self._is_existing_account,
            }

            return result

        except Exception as e:
            self._log(f"注册过程中发生未预期错误: {e}", "error")
            result.error_message = str(e)
            return result

    def save_to_database(self, result: RegistrationResult) -> bool:
        """
        保存注册结果到数据库

        Args:
            result: 注册结果

        Returns:
            是否保存成功
        """
        if not result.success:
            return False

        try:
            # 获取默认 client_id
            settings = get_settings()

            with get_db() as db:
                # 保存账户信息
                account = crud.create_account(
                    db,
                    email=result.email,
                    password=result.password,
                    client_id=settings.openai_client_id,
                    session_token=result.session_token,
                    email_service=self.email_service.service_type.value,
                    email_service_id=self.email_info.get("service_id") if self.email_info else None,
                    account_id=result.account_id,
                    workspace_id=result.workspace_id,
                    access_token=result.access_token,
                    refresh_token=result.refresh_token,
                    id_token=result.id_token,
                    proxy_used=self.proxy_url,
                    extra_data=result.metadata,
                    source=result.source
                )

                self._log(f"账户已保存到数据库，ID: {account.id}")
                return True

        except Exception as e:
            self._log(f"保存到数据库失败: {e}", "error")
            return False
