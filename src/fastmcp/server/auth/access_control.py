"""Access control utilities for per-component scope checking."""

from __future__ import annotations

from fastmcp.exceptions import ScopeError
from fastmcp.server.dependencies import get_access_token


def check_scopes(required_scopes: list[str] | None, token_scopes: list[str]) -> bool:
    """Check if token scopes satisfy the required scopes.

    Args:
        required_scopes: List of scopes required to access the component.
            If None or empty, no scope check is performed (returns True).
        token_scopes: List of scopes from the access token.

    Returns:
        True if token has all required scopes (or no scopes required), False otherwise.
    """
    if not required_scopes:
        # No scope requirement - allow access
        return True

    # Token must have all required scopes (subset check)
    required_set = set(required_scopes)
    token_set = set(token_scopes)
    return required_set.issubset(token_set)


def get_token_scopes() -> list[str]:
    """Extract scopes from the current access token.

    Returns:
        List of scopes from the current access token, or empty list if no token available.
    """
    access_token = get_access_token()
    if access_token is None:
        return []
    return access_token.scopes or []


def raise_scope_error(
    component_name: str, required_scopes: list[str], token_scopes: list[str]
) -> None:
    """Raise a ScopeError with a descriptive message.

    Args:
        component_name: Name of the component (tool/resource/prompt) that requires scopes.
        required_scopes: List of scopes required to access the component.
        token_scopes: List of scopes from the access token.

    Raises:
        ScopeError: Always raises with a descriptive error message.
    """
    missing_scopes = set(required_scopes) - set(token_scopes)
    raise ScopeError(
        f"Insufficient scopes to access {component_name!r}. "
        f"Required: {sorted(required_scopes)}, "
        f"Token has: {sorted(token_scopes)}, "
        f"Missing: {sorted(missing_scopes)}"
    )


def check_component_access(component_name: str, required_scopes: list[str] | None) -> None:
    """Check if the current token has sufficient scopes to access a component.

    This is the main function to use for access control checks. It:
    1. Gets the current token's scopes
    2. Checks if they satisfy the required scopes
    3. Raises ScopeError if access is denied

    If no auth is configured on the server, access is allowed (backward compatible).

    Args:
        component_name: Name of the component (tool/resource/prompt) being accessed.
        required_scopes: List of scopes required to access the component.
            If None or empty, no check is performed.

    Raises:
        ScopeError: If the token doesn't have the required scopes.
    """
    if not required_scopes:
        # No scope requirement - allow access
        return

    # Check if auth is configured on the server
    # If no auth is configured, allow access (backward compatible)
    try:
        from fastmcp.server.dependencies import get_context

        context = get_context()
        fastmcp = context.fastmcp
        if fastmcp.auth is None:
            # No auth configured - allow access to maintain backward compatibility
            return
    except (RuntimeError, AttributeError):
        # Can't get FastMCP instance or context - assume auth might be configured and check token
        pass

    token_scopes = get_token_scopes()
    if not check_scopes(required_scopes, token_scopes):
        raise_scope_error(component_name, required_scopes, token_scopes)
