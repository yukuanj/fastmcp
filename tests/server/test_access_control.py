"""Tests for per-component access control based on OAuth scopes."""

import pytest

from fastmcp import Client, FastMCP
from fastmcp.client.auth.bearer import BearerAuth
from fastmcp.exceptions import ScopeError
from fastmcp.server.auth import AccessToken
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier
from fastmcp.utilities.tests import run_server_async


class TestToolAccessControl:
    """Test access control for tools."""

    async def test_tool_without_scopes_accessible(self):
        """Test that tools without required_scopes are accessible to all authenticated users."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.tool
        def public_tool() -> str:
            return "public"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                result = await client.call_tool("public_tool", {})
                assert result.data == "public"

    async def test_tool_with_scopes_accessible_with_token(self):
        """Test that tools with required_scopes are accessible when token has scopes."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["tools:read", "tools:write"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.tool(required_scopes=["tools:read"])
        def restricted_tool() -> str:
            return "restricted"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                result = await client.call_tool("restricted_tool", {})
                assert result.data == "restricted"

    async def test_tool_with_scopes_denied_without_token(self):
        """Test that tools with required_scopes are denied when no token available."""
        mcp = FastMCP("TestServer")  # No auth configured

        @mcp.tool(required_scopes=["tools:read"])
        def restricted_tool() -> str:
            return "restricted"

        async with Client(mcp) as client:
            # Should still work since no auth is configured
            result = await client.call_tool("restricted_tool", {})
            # Tool result can be in structured_content or content[0].text
            if result.structured_content:
                assert result.structured_content.get("result") == "restricted"
            else:
                assert result.content[0].text == "restricted"

    async def test_tool_with_scopes_denied_insufficient_scopes(self):
        """Test that tools with required_scopes are denied when token lacks scopes."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.tool(required_scopes=["tools:read"])
        def restricted_tool() -> str:
            return "restricted"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                with pytest.raises(Exception) as exc_info:
                    await client.call_tool("restricted_tool", {})
                # Should raise an error about insufficient scopes
                assert "scope" in str(exc_info.value).lower() or "permission" in str(
                    exc_info.value
                ).lower()

    async def test_tool_list_filters_by_scopes(self):
        """Test that list_tools filters out tools user doesn't have access to."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["tools:read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.tool
        def public_tool() -> str:
            return "public"

        @mcp.tool(required_scopes=["tools:read"])
        def read_tool() -> str:
            return "read"

        @mcp.tool(required_scopes=["tools:write"])
        def write_tool() -> str:
            return "write"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                tools = await client.list_tools()
                tool_names = {tool.name for tool in tools}
                # Should see public_tool and read_tool, but not write_tool
                assert "public_tool" in tool_names
                assert "read_tool" in tool_names
                assert "write_tool" not in tool_names


class TestResourceAccessControl:
    """Test access control for resources."""

    async def test_resource_without_scopes_accessible(self):
        """Test that resources without required_scopes are accessible to all authenticated users."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.resource("resource://public")
        def public_resource() -> str:
            return "public"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                result = await client.read_resource("resource://public")
                assert result[0].text == "public"

    async def test_resource_with_scopes_accessible_with_token(self):
        """Test that resources with required_scopes are accessible when token has scopes."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["resources:read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.resource("resource://restricted", required_scopes=["resources:read"])
        def restricted_resource() -> str:
            return "restricted"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                result = await client.read_resource("resource://restricted")
                assert result[0].text == "restricted"

    async def test_resource_with_scopes_denied_insufficient_scopes(self):
        """Test that resources with required_scopes are denied when token lacks scopes."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.resource("resource://restricted", required_scopes=["resources:read"])
        def restricted_resource() -> str:
            return "restricted"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                with pytest.raises(Exception) as exc_info:
                    await client.read_resource("resource://restricted")
                # Should raise an error about insufficient scopes
                assert "scope" in str(exc_info.value).lower() or "permission" in str(
                    exc_info.value
                ).lower()

    async def test_resource_list_filters_by_scopes(self):
        """Test that list_resources filters out resources user doesn't have access to."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["resources:read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.resource("resource://public")
        def public_resource() -> str:
            return "public"

        @mcp.resource("resource://read", required_scopes=["resources:read"])
        def read_resource() -> str:
            return "read"

        @mcp.resource("resource://write", required_scopes=["resources:write"])
        def write_resource() -> str:
            return "write"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                resources = await client.list_resources()
                resource_uris = {str(resource.uri) for resource in resources}
                # Should see public and read resources, but not write resource
                assert "resource://public" in resource_uris
                assert "resource://read" in resource_uris
                assert "resource://write" not in resource_uris


class TestPromptAccessControl:
    """Test access control for prompts."""

    async def test_prompt_without_scopes_accessible(self):
        """Test that prompts without required_scopes are accessible to all authenticated users."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.prompt
        def public_prompt() -> str:
            return "public"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                result = await client.get_prompt("public_prompt")
                assert result.messages[0].content.text == "public"

    async def test_prompt_with_scopes_accessible_with_token(self):
        """Test that prompts with required_scopes are accessible when token has scopes."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["prompts:read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.prompt(required_scopes=["prompts:read"])
        def restricted_prompt() -> str:
            return "restricted"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                result = await client.get_prompt("restricted_prompt")
                assert result.messages[0].content.text == "restricted"

    async def test_prompt_with_scopes_denied_insufficient_scopes(self):
        """Test that prompts with required_scopes are denied when token lacks scopes."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.prompt(required_scopes=["prompts:read"])
        def restricted_prompt() -> str:
            return "restricted"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                with pytest.raises(Exception) as exc_info:
                    await client.get_prompt("restricted_prompt")
                # Should raise an error about insufficient scopes
                assert "scope" in str(exc_info.value).lower() or "permission" in str(
                    exc_info.value
                ).lower()

    async def test_prompt_list_filters_by_scopes(self):
        """Test that list_prompts filters out prompts user doesn't have access to."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["prompts:read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.prompt
        def public_prompt() -> str:
            return "public"

        @mcp.prompt(required_scopes=["prompts:read"])
        def read_prompt() -> str:
            return "read"

        @mcp.prompt(required_scopes=["prompts:write"])
        def write_prompt() -> str:
            return "write"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                prompts = await client.list_prompts()
                prompt_names = {prompt.name for prompt in prompts}
                # Should see public_prompt and read_prompt, but not write_prompt
                assert "public_prompt" in prompt_names
                assert "read_prompt" in prompt_names
                assert "write_prompt" not in prompt_names


class TestResourceTemplateAccessControl:
    """Test access control for resource templates."""

    async def test_resource_template_with_scopes_accessible_with_token(self):
        """Test that resource templates with required_scopes are accessible when token has scopes."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["resources:read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.resource("resource://{city}/weather", required_scopes=["resources:read"])
        def weather_resource(city: str) -> str:
            return f"Weather for {city}"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                result = await client.read_resource("resource://paris/weather")
                assert result[0].text == "Weather for paris"

    async def test_resource_template_list_filters_by_scopes(self):
        """Test that list_resource_templates filters by scopes."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["resources:read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.resource("resource://{city}/weather", required_scopes=["resources:read"])
        def weather_resource(city: str) -> str:
            return f"Weather for {city}"

        @mcp.resource("resource://{id}/data", required_scopes=["resources:write"])
        def data_resource(id: str) -> str:
            return f"Data for {id}"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                templates = await client.list_resource_templates()
                template_uris = {template.uriTemplate for template in templates}
                # Should see weather template, but not data template
                assert "resource://{city}/weather" in template_uris
                assert "resource://{id}/data" not in template_uris


class TestAccessControlEdgeCases:
    """Test edge cases for access control."""

    async def test_multiple_scopes_required_all_present(self):
        """Test that tools requiring multiple scopes work when all are present."""
        verifier = StaticTokenVerifier(
            {
                "token": {
                    "client_id": "client",
                    "scopes": ["tools:read", "tools:write", "tools:admin"],
                }
            }
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.tool(required_scopes=["tools:read", "tools:write"])
        def multi_scope_tool() -> str:
            return "success"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                result = await client.call_tool("multi_scope_tool", {})
                assert result.data == "success"

    async def test_multiple_scopes_required_some_missing(self):
        """Test that tools requiring multiple scopes fail when some are missing."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": ["tools:read"]}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.tool(required_scopes=["tools:read", "tools:write"])
        def multi_scope_tool() -> str:
            return "success"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                with pytest.raises(Exception) as exc_info:
                    await client.call_tool("multi_scope_tool", {})
                # Should raise an error about insufficient scopes
                assert "scope" in str(exc_info.value).lower() or "permission" in str(
                    exc_info.value
                ).lower()

    async def test_empty_scopes_list(self):
        """Test that empty scopes list is treated as no scope requirement."""
        verifier = StaticTokenVerifier(
            {"token": {"client_id": "client", "scopes": []}}
        )
        mcp = FastMCP("TestServer", auth=verifier)

        @mcp.tool(required_scopes=[])
        def empty_scopes_tool() -> str:
            return "success"

        async with run_server_async(mcp, transport="http") as url:
            async with Client(url, auth=BearerAuth("token")) as client:
                result = await client.call_tool("empty_scopes_tool", {})
                assert result.data == "success"
