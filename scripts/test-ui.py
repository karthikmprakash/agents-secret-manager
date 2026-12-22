#!/usr/bin/env python3
"""Opt-in browser regressions. Starts isolated Go fixtures; never the real vault.

Requires: python3 -m pip install playwright && python3 -m playwright install chromium
Run from the repository root: python3 scripts/test-ui.py
"""
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parent.parent
processes = []


def fixture(seeded):
    env = dict(os.environ, SM_UI_PREVIEW="1", SM_UI_PREVIEW_SEEDED="1" if seeded else "0")
    process = subprocess.Popen(
        ["go", "test", "-v", "./internal/uiserver", "-run", "^TestInteractivePreview$", "-timeout", "16m"],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, start_new_session=True,
    )
    processes.append(process)
    url = None
    workdir = None
    for line in process.stdout:
        if "UI_PREVIEW_CWD=" in line:
            workdir = line.strip().split("UI_PREVIEW_CWD=", 1)[1]
        if "UI_PREVIEW_URL=" in line:
            url = line.strip().split("UI_PREVIEW_URL=", 1)[1]
        if url and workdir:
            break
    if not url or not workdir:
        raise RuntimeError("Isolated UI fixture did not start")
    return url, workdir


def session_headers(page):
    """Headers for direct API calls; the startup link itself works only once."""
    token = page.evaluate("sessionStorage.getItem('sm-session')")
    assert token, "The page did not sign in"
    return {"Authorization": f"Bearer {token}"}


def import_text(page, text):
    page.locator("#importBtn").click()
    page.locator("#pasteData").fill(text)
    with page.expect_response(lambda res: res.url.endswith("/api/detect")):
        page.locator("#detectBtn").click()
    expect(page.locator(".review-entry").first).to_be_visible()


def save_import(page):
    expect(page.locator("#saveBtn")).to_be_enabled(timeout=10000)
    with page.expect_response(lambda res: res.url.endswith("/api/add-detected")) as response:
        page.locator("#saveBtn").click()
    assert response.value.ok
    expect(page.locator("#sheet")).to_be_hidden()


def run():
    seeded, seeded_dir = fixture(True)
    fresh, _ = fixture(False)
    with tempfile.TemporaryDirectory(prefix="sm-ui-regressions-") as temp_output, sync_playwright() as pw:
        output = os.environ.get("SM_UI_SCREENSHOTS", temp_output)
        Path(output).mkdir(parents=True, exist_ok=True)
        browser = pw.chromium.launch()
        context = browser.new_context(viewport={"width": 1440, "height": 960}, accept_downloads=True)
        page = context.new_page()
        errors = []
        external_requests = []
        def watch(target):
            target.on("pageerror", lambda error: errors.append(str(error)))
            target.on("request", lambda request: external_requests.append("external") if urlsplit(request.url).scheme in ("http", "https") and urlsplit(request.url).hostname != "127.0.0.1" else None)
        watch(page)
        page.goto(seeded, wait_until="networkidle")
        home = seeded.split("?")[0]
        headers = session_headers(page)
        assert not context.cookies(), "Cookies reach every port on this host"
        page.request.post(home + "api/add", headers=headers, data={
            "name": "DEMO_CONFIG_URL",
            "value": "https://demo.example.org",
            "sensitive": False,
        })
        page.reload(wait_until="networkidle")
        config_row = page.locator(".secret", has_text="DEMO_CONFIG_URL")
        expect(config_row.locator(".secret-value")).to_have_text("https://demo.example.org")
        # Config values are plain and have no reveal control.
        assert config_row.locator(".reveal-value").count() == 0
        secret_row = page.locator(".secret", has_text="AWS_ACCESS_KEY_ID").first
        expect(secret_row.locator(".secret-value")).to_contain_text("••••")
        # Every reveal control sits in the same right-aligned action group, so
        # the eyes line up in one column and never touch the value text.
        eyes = page.locator(".secret .reveal-value")
        assert eyes.count() >= 2
        eye_boxes = [eyes.nth(i).bounding_box() for i in range(eyes.count())]
        assert all(abs(b["x"] - eye_boxes[0]["x"]) <= 1 for b in eye_boxes), eye_boxes
        assert all(abs(b["width"] - eye_boxes[0]["width"]) <= 1 for b in eye_boxes), eye_boxes
        value_box = secret_row.locator(".secret-value").bounding_box()
        eye_box = secret_row.locator(".reveal-value").bounding_box()
        assert value_box and eye_box
        assert eye_box["x"] >= value_box["x"] + value_box["width"], (value_box, eye_box)
        # The overflow menu keeps the same place on rows with and without a
        # reveal control, so the right edge of the list stays stable.
        menus = page.locator(".secret .row-menu > summary")
        menu_boxes = [menus.nth(i).bounding_box() for i in range(menus.count())]
        assert all(abs(b["x"] - menu_boxes[0]["x"]) <= 1 for b in menu_boxes), menu_boxes
        secret_row.locator(".reveal-value").click()
        expect(secret_row.locator(".secret-value")).to_have_text("demo-key-not-real")
        secret_row.locator(".reveal-value").click()
        expect(secret_row.locator(".secret-value")).to_contain_text("••••")

        text = "my email address is first@example.org\nsecond@example.org\nOPENAI_API_KEY=dummy-new-key\nCUSTOM_SETTING=opaque-value\nBASE_URL=https://example.org?signature=dummy\nunrecognized sentence"
        import_text(page, text)
        expect(page.locator(".review-entry")).to_have_count(5)
        expect(page.locator("#detectWarnings")).to_contain_text("Line 6")
        first = page.locator(".review-entry").nth(0)
        first.locator(".review-name").fill("PERSONAL_EMAIL")
        first.locator(".review-value").fill("edited@example.org")
        first.locator(".review-service").fill("personal")
        first.locator(".review-kind").select_option("secret")
        expect(first.locator(".review-value")).to_have_attribute("type", "password")
        expect(page.locator(".review-entry").nth(3).locator(".review-kind")).to_have_value("secret")
        expect(page.locator(".review-entry").nth(4).locator(".review-kind")).to_have_value("secret")
        expect(page.locator("#saveBtn")).to_be_enabled(timeout=10000)
        page.screenshot(path=str(Path(output) / "editable-review.png"))
        save_import(page)
        expect(page.locator('.secret-group[aria-label="personal"]')).to_be_visible()

        import_text(page, "AWS_ACCESS_KEY_ID=different-dummy-value")
        row = page.locator(".review-entry").first
        row.locator(".review-select").check()
        expect(page.locator("#reviewStatus")).to_contain_text("conflicts", timeout=10000)
        expect(page.locator("#saveBtn")).to_be_disabled()
        row.locator(".review-name").fill("SECOND_AWS_KEY")
        save_import(page)

        # Group edits act only on labels and have a guarded Undo. The group
        # header carries one disclosure, not a labeled button per section.
        group = page.locator('.secret-group[aria-label="personal"]')
        assert group.locator(".group-head > button").count() == 0
        group.locator(".group-actions summary").click()
        group.get_by_role("button", name="Manage group").click()
        page.locator("#fGroup").fill("contacts")
        page.locator("#fGroup").press("Escape")
        page.locator("#saveBtn").click()
        expect(page.locator('.secret-group[aria-label="contacts"]')).to_be_visible()
        page.locator(".toast").filter(has=page.get_by_role("button", name="Undo")).get_by_role("button", name="Undo").click()
        expect(page.locator('.secret-group[aria-label="personal"]')).to_be_visible()

        # A group that spans scopes still gets one control in its header, and
        # the menu names the scope it will act on.
        Path(seeded_dir, ".agentsecrets.toml").write_text(
            '[secrets.PROJECT_MEMBER]\n'
            'ref = "vault://global/PROJECT_MEMBER"\n'
            'transport = "env"\n'
            'service = "personal"\n'
        )
        page.request.post(home + "api/add", headers=headers, data={
            "name": "PROJECT_MEMBER",
            "value": "dummy-project-value",
            "scope": "project",
            "service": "personal",
        })
        page.reload(wait_until="networkidle")
        multi = page.locator('.secret-group[aria-label="personal"]')
        expect(multi.locator(".secret-name", has_text="PROJECT_MEMBER")).to_be_visible()
        assert multi.locator(".group-head > button").count() == 0
        assert multi.locator(".group-actions > details").count() == 1
        multi.locator(".group-actions summary").click()
        expect(multi.get_by_role("button", name="Manage global group")).to_be_visible()
        expect(multi.get_by_role("button", name="Manage project group")).to_be_visible()
        multi.locator(".group-actions summary").click()

        # Rename and delete use an in-page dialog, which desktop shells show too.
        page.locator(".secret", has_text="SECOND_AWS_KEY").locator(".row-menu > summary").click()
        page.locator(".secret", has_text="SECOND_AWS_KEY").get_by_role("button", name="Rename").click()
        page.locator("dialog.ask input").fill("RENAMED_AWS_KEY")
        page.locator("dialog.ask").get_by_role("button", name="Rename").click()
        renamed = page.locator(".secret", has_text="RENAMED_AWS_KEY")
        expect(renamed).to_be_visible()
        renamed.locator(".row-menu > summary").click()
        renamed.get_by_role("button", name="Delete").click()
        page.locator("dialog.ask").get_by_role("button", name="Cancel").click()
        expect(renamed).to_be_visible()
        renamed.locator(".row-menu > summary").click()
        renamed.get_by_role("button", name="Delete").click()
        page.locator("dialog.ask").get_by_role("button", name="Delete").click()
        expect(renamed).to_have_count(0)

        # Export and verify locally. Only encrypted bytes leave the HTTP response.
        page.locator('[data-view="recovery"]').click()
        password = "browser test recovery passphrase"
        page.locator("#backupPassword").fill(password)
        page.locator("#backupConfirm").fill(password)
        with page.expect_download(timeout=60000) as download:
            page.locator("#backupBtn").click()
        archive = Path(output) / "test-recovery.age"
        download.value.save_as(archive)
        assert b"dummy-new-key" not in archive.read_bytes()
        page.locator("#restoreFile").set_input_files(archive)
        page.locator("#restorePassword").fill(password)
        page.locator("#verifyBackupBtn").click()
        expect(page.locator("#restoreStatus")).to_contain_text("Verified:", timeout=60000)
        expect(page.locator("#restoreBtn")).to_be_hidden()
        page.screenshot(path=str(Path(output) / "recovery.png"))

        destination = context.new_page()
        watch(destination)
        destination.goto(fresh, wait_until="networkidle")
        destination.locator('[data-view="recovery"]').click()
        with destination.expect_file_chooser() as chooser:
            destination.locator("#restoreFileBtn").click()
        chooser.value.set_files(str(archive))
        expect(destination.locator("#restoreFileName")).to_contain_text(archive.name)
        destination.locator("#restorePassword").fill(password)
        destination.locator("#verifyBackupBtn").click()
        expect(destination.locator("#restoreBtn")).to_be_visible(timeout=60000)
        destination.locator("#restoreBtn").click()
        expect(destination.locator("#restoreStatus")).to_contain_text("Restore complete", timeout=60000)
        destination.locator('[data-view="secrets"]').click()
        expect(destination.locator(".secret-name").filter(has_text="PERSONAL_EMAIL")).to_be_visible()
        destination.close()

        for scheme in ("light", "dark"):
            for width, height in ((1440, 960), (1040, 720), (390, 844)):
                test_page = browser.new_page(viewport={"width": width, "height": height}, color_scheme=scheme)
                watch(test_page)
                test_page.add_init_script(
                    "sessionStorage.setItem('sm-session', %s)" % json.dumps(headers["Authorization"].split()[1]))
                test_page.goto(home, wait_until="networkidle")
                import_text(test_page, '{"modal":{"tokenId":"dummy-token-id","profile":"sandbox"}}')
                expect(test_page.locator(".review-entry")).to_have_count(2)
                geometry = test_page.evaluate("""() => ({
                  width: innerWidth,
                  scroll: document.documentElement.scrollWidth,
                  formWidth: document.getElementById('secretForm').clientWidth,
                  formScroll: document.getElementById('secretForm').scrollWidth
                })""")
                assert geometry["scroll"] <= geometry["width"], geometry
                assert geometry["formScroll"] <= geometry["formWidth"], geometry
                # The secret list must not overflow, and the row actions must
                # stay in one column at every width.
                list_geometry = test_page.evaluate("""() => {
                  const rows = [...document.querySelectorAll('.secret')];
                  const box = (el) => { const r = el.getBoundingClientRect(); return Math.round(r.x); };
                  const eyes = rows.map((r) => r.querySelector('.reveal-value')).filter(Boolean);
                  const menus = rows.map((r) => r.querySelector('.row-menu > summary'));
                  return {
                    scroll: document.documentElement.scrollWidth,
                    width: innerWidth,
                    listScroll: document.getElementById('secretList').scrollWidth,
                    listWidth: document.getElementById('secretList').clientWidth,
                    eyeX: [...new Set(eyes.map(box))],
                    menuX: [...new Set(menus.map(box))],
                  };
                }""")
                assert list_geometry["scroll"] <= list_geometry["width"], list_geometry
                assert list_geometry["listScroll"] <= list_geometry["listWidth"], list_geometry
                assert len(list_geometry["eyeX"]) <= 1, list_geometry
                assert len(list_geometry["menuX"]) <= 1, list_geometry
                # Screenshots use only the fixture's dummy values.
                test_page.screenshot(path=str(Path(output) / f"import-{scheme}-{width}.png"))
                test_page.close()
        assert not errors, errors
        assert not external_requests, "The UI attempted a non-loopback request"
        browser.close()
    print("PASS: editable import, conflict checks, group Undo, encrypted recovery, 6 theme/viewport combinations")


if __name__ == "__main__":
    try:
        run()
    finally:
        for process in processes:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
