"""baltcore-auth: reusable login module for Baltcore sites."""
from .config import AuthConfig
from .models import Account, AuthBase
from .service import (AccountNotFound, AccountState, AccountStatus, Auth, AuthError, ImportResult,
                      NotEligible)

__version__ = "0.1.0"

__all__ = [
    "Account",
    "AccountNotFound",
    "AccountState",
    "AccountStatus",
    "Auth",
    "AuthBase",
    "AuthConfig",
    "AuthError",
    "ImportResult",
    "NotEligible",
    "__version__",
]
