"""ENG-023B: static web workspace mount (V14 scaffold, S-series untrusted content)."""

from pathlib import Path

import httpx
import pytest

from cdos.api.app import create_app
from cdos.settings import Settings

INDEX = "<!doctype html><title>CDOS</title><div id=root></div>"


def _client(dist: Path) -> httpx.AsyncClient:
    app = create_app(Settings(web_dist_dir=dist))
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


@pytest.fixture
def dist(tmp_path: Path) -> Path:
    root = tmp_path / "dist"
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text(INDEX)
    (root / "assets" / "app.js").write_text("export {};")
    (tmp_path / "secret.txt").write_text("outside the build")
    return root


@pytest.mark.asyncio
async def test_no_mount_when_build_is_absent(tmp_path: Path) -> None:
    async with _client(tmp_path / "missing") as client:
        assert (await client.get("/")).status_code == 404
        assert (await client.get("/sources")).status_code == 404
        assert (await client.get("/health/live")).json() == {"status": "ok"}


@pytest.mark.asyncio
async def test_serves_index_with_security_headers(dist: Path) -> None:
    async with _client(dist) as client:
        response = await client.get("/")
    assert response.status_code == 200
    assert response.text == INDEX
    assert response.headers["content-security-policy"].startswith("default-src 'self'")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.asyncio
async def test_serves_assets_and_spa_fallback(dist: Path) -> None:
    async with _client(dist) as client:
        asset = await client.get("/assets/app.js")
        deep = await client.get("/coverage/some/view")
        missing_asset = await client.get("/assets/missing.js")
    assert asset.status_code == 200 and asset.text == "export {};"
    assert deep.status_code == 200 and deep.text == INDEX
    assert missing_asset.status_code == 404
    assert missing_asset.json()["error"]["code"] == "not_found"


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/api/v1/unknown", "/api", "/health/unknown", "/openapi.json/x"])
async def test_api_paths_never_fall_back_to_spa(dist: Path, path: str) -> None:
    async with _client(dist) as client:
        response = await client.get(path)
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/json")
    assert response.json()["error"]["code"] == "not_found"


@pytest.mark.asyncio
async def test_api_routes_take_precedence(dist: Path) -> None:
    async with _client(dist) as client:
        capabilities = await client.get("/api/v1/system/capabilities")
        whoami = await client.get("/api/v1/whoami")
    assert capabilities.json()["mode"] == "evaluation"
    assert whoami.json()["error"]["code"] == "identity_unavailable"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path", ["/../secret.txt", "/%2e%2e/secret.txt", "/assets/..%2f..%2fsecret.txt"]
)
async def test_traversal_does_not_leave_build_directory(dist: Path, path: str) -> None:
    async with _client(dist) as client:
        response = await client.get(path)
    assert "outside the build" not in response.text


@pytest.mark.asyncio
async def test_symlink_out_of_build_is_refused(dist: Path) -> None:
    (dist / "link.txt").symlink_to(dist.parent / "secret.txt")
    async with _client(dist) as client:
        response = await client.get("/link.txt")
    assert response.status_code == 404
    assert "outside the build" not in response.text


@pytest.mark.asyncio
async def test_symlinked_index_outside_build_is_not_registered(tmp_path: Path) -> None:
    root = tmp_path / "dist"
    root.mkdir()
    (tmp_path / "outside.html").write_text("outside the build")
    (root / "index.html").symlink_to(tmp_path / "outside.html")
    async with _client(root) as client:
        for path in ("/", "/sources", "/coverage/view"):
            response = await client.get(path)
            assert response.status_code == 404
            assert "outside the build" not in response.text


@pytest.mark.asyncio
async def test_index_swapped_for_outside_symlink_after_start_is_not_served(dist: Path) -> None:
    async with _client(dist) as client:
        assert (await client.get("/")).status_code == 200
        (dist / "index.html").unlink()
        (dist / "index.html").symlink_to(dist.parent / "secret.txt")
        for path in ("/", "/sources"):
            response = await client.get(path)
            assert response.status_code == 404
            assert "outside the build" not in response.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/sources",
        "/api/v1/agents",
        "/api/v1/catalog/profiles",
        "/api/v1/evidence/00000000-0000-4000-8000-000000000001",
        "/api/v1/sources/not/a/route",
    ],
)
async def test_workspace_api_routes_are_never_served_the_index(dist: Path, path: str) -> None:
    async with _client(dist) as client:
        response = await client.get(path)
    assert response.headers["content-type"].startswith("application/json")
    assert response.text != INDEX
    assert response.status_code in {401, 403, 404, 405, 422, 503}
    assert isinstance(response.json()["error"]["code"], str)
