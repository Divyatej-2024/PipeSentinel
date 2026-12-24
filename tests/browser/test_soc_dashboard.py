"""Browser checks. DEMO_URL serves the built page alone; LIVE_URL is the Node server with a token."""
import os

import pytest
from playwright.sync_api import Page, expect

DEMO_URL = os.getenv("PIPESENTINEL_DEMO_URL", "http://127.0.0.1:4173")
LIVE_URL = os.getenv("PIPESENTINEL_LIVE_URL")
TOKEN = os.getenv("PIPESENTINEL_TOKEN", "")


@pytest.fixture(autouse=True)
def no_page_errors(page: Page):
    errors: list[str] = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    yield
    assert not errors, " | ".join(errors)


@pytest.mark.parametrize("width", [360, 768, 1365])
def test_no_sideways_scrolling(page: Page, width: int) -> None:
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(DEMO_URL)
    expect(page.get_by_role("heading", level=1)).to_contain_text("10 alerts are waiting")
    assert page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth") <= 0


def test_triage_an_alert(page: Page) -> None:
    page.goto(DEMO_URL)
    case = page.get_by_role("article")
    expect(case.get_by_role("heading", level=2)).to_have_text("Successful login after repeated failures")
    case.get_by_role("button", name="Start investigating").click()
    expect(case).to_contain_text("Investigating.")
    case.get_by_role("textbox").fill("Owner says it was not them")
    case.get_by_role("button", name="Close: real attack").click()
    expect(case).to_contain_text("Closed: true positive")
    expect(case).to_contain_text("Owner says it was not them")
    expect(page.get_by_role("heading", level=1)).to_contain_text("9 alerts are waiting")


def test_download_report(page: Page) -> None:
    page.goto(DEMO_URL)
    with page.expect_download() as download:
        page.get_by_role("button", name="Download alert report").click()
    text = open(download.value.path(), encoding="utf-8").read()
    assert text.startswith("# Alert report: Successful login after repeated failures")


def test_import_sample_log(page: Page) -> None:
    page.goto(DEMO_URL)
    page.get_by_role("button", name="Linux sample").click()
    page.get_by_role("button", name="Check log").click()
    expect(page.get_by_text("13 events found, 4 alerts raised")).to_be_visible()
    page.get_by_label("Search by address, asset or account").fill("203.0.113.99")
    expect(page.locator(".queue li")).to_have_count(3)


def test_close_a_whole_incident(page: Page) -> None:
    page.goto(DEMO_URL)
    incident = page.locator(".incident")
    expect(incident.get_by_role("heading")).to_have_text("Likely break-in on db-01")
    expect(incident.locator(".chain li")).to_have_count(7)
    with page.expect_download() as download:
        incident.get_by_role("button", name="Download incident report").click()
    assert "Security log cleared" in open(download.value.path(), encoding="utf-8").read()
    incident.get_by_role("button", name="Close whole incident").click()
    incident.get_by_role("textbox").fill("Server isolated, account disabled")
    incident.get_by_role("button", name="Close 7 alerts as a real attack").click()
    expect(incident).to_contain_text("All closed.")
    expect(page.get_by_role("heading", level=1)).to_contain_text("3 alerts are waiting")


def test_approve_and_revoke_a_source(page: Page) -> None:
    page.goto(DEMO_URL)
    page.locator(".queue li", has_text="Port scan").get_by_role("button").click()
    case = page.get_by_role("article")
    case.get_by_text("This source is known and safe").click()
    case.get_by_label("Reason").fill("Weekly scanner")
    case.get_by_role("button", name="Approve source").click()
    expect(case).to_contain_text("Closed: benign")
    approved = page.locator(".approved")
    expect(approved).to_contain_text("198.51.100.77")
    approved.get_by_role("button", name="End approval").click()
    expect(approved).to_contain_text("None.")


def test_break_in_signs_offer_no_approval(page: Page) -> None:
    page.goto(DEMO_URL)
    expect(page.get_by_role("article")).to_contain_text("Successful login after repeated failures")
    expect(page.get_by_text("This source is known and safe")).to_have_count(0)


def test_import_windows_file_saved_as_utf16(page: Page) -> None:
    page.goto(DEMO_URL)
    page.get_by_role("button", name="Windows sample").click()
    xml = page.get_by_label("Log", exact=True).input_value()
    page.locator("input[type=file]").set_input_files({"name": "security.xml", "mimeType": "text/xml", "buffer": xml.encode("utf-16")})
    expect(page.get_by_text("security.xml is ready to check")).to_be_visible()
    page.get_by_role("button", name="Check log").click()
    expect(page.get_by_text("12 events found, 5 alerts raised")).to_be_visible()
    expect(page.get_by_role("heading", name="Likely break-in on FIN-PC-07")).to_be_visible()


def test_a_live_drill_from_start_to_marks(page: Page) -> None:
    page.clock.install()
    page.goto(DEMO_URL)
    page.get_by_role("button", name="Start a level 1 drill").click()
    expect(page.get_by_role("heading", name="Level 1 drill")).to_be_visible()
    expect(page.locator(".queue li")).to_have_count(0)
    reading = None
    for _ in range(60):
        page.clock.run_for(2_000)
        title = page.locator("#case-title")
        if reading is None and title.count():
            reading = title.inner_text()
        elif reading:
            assert title.inner_text() == reading, "a new alert replaced the one being read"
        if page.get_by_text("The attack is over.").count():
            break
    expect(page.locator(".arrival")).to_contain_text("ew alert")
    while page.get_by_text("left to close").count():
        page.get_by_role("button", name="Close: real attack").click()
        page.clock.run_for(500)
        follow = page.get_by_role("button", name="Next alert:")
        if follow.count():
            follow.click()
    expect(page.locator("#drill-title")).to_contain_text("decisions right")
    expect(page.locator(".marks .wrong").first).to_contain_text("harmless")
    page.get_by_role("button", name="Back to the example").click()
    expect(page.get_by_role("heading", level=1)).to_contain_text("10 alerts are waiting")


def test_the_saved_level_is_used(page: Page) -> None:
    page.goto(DEMO_URL)
    page.evaluate("localStorage.setItem('pipesentinel.drill-level', '4')")
    page.reload()
    expect(page.get_by_role("button", name="Start a level 4 drill")).to_be_visible()


@pytest.mark.skipif(not LIVE_URL, reason="PIPESENTINEL_LIVE_URL is not set")
def test_live_server_accounts_and_updates(page: Page, browser) -> None:
    password = "correct horse battery"
    page.goto(LIVE_URL)
    page.get_by_label("Setup token").fill("wrong")
    page.get_by_label("Your name").fill("Divya")
    page.get_by_label("Username").fill("divya")
    page.get_by_label("Password").fill(password)
    page.get_by_role("button", name="Create account").click()
    expect(page.get_by_role("alert")).to_contain_text("Sign in to continue")
    page.get_by_label("Setup token").fill(TOKEN)
    page.get_by_role("button", name="Create account").click()
    expect(page.locator(".bar")).to_contain_text("Divya")
    page.reload()
    expect(page.locator(".bar")).to_contain_text("Divya")

    page.get_by_text("Add an account").click()
    page.get_by_label("Name", exact=True).fill("Sam")
    page.get_by_label("Username").fill("sam")
    page.get_by_label("First password").fill(password)
    page.get_by_role("button", name="Create account").click()
    expect(page.get_by_text("Account created for Sam")).to_be_visible()

    other = browser.new_page()
    other.goto(LIVE_URL)
    other.get_by_label("Username").fill("sam")
    other.get_by_label("Password").fill("not the password")
    other.get_by_role("button", name="Sign in").click()
    expect(other.get_by_role("alert")).to_contain_text("don't match")
    other.get_by_label("Password").fill(password)
    other.get_by_role("button", name="Sign in").click()
    expect(other.locator(".bar")).to_contain_text("Sam")
    expect(other.get_by_role("button", name="Disable")).to_have_count(0)

    before = page.locator(".queue li").count()
    page.request.post(f"{LIVE_URL}/api/logs", headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "text/plain"},
                      data="Dec 20 10:00:00 app-09 useradd[3]: new user: name=eve, UID=1002, GID=1002")
    expect(page.locator(".queue li")).to_have_count(before + 1, timeout=5_000)
    expect(page.locator(".arrival")).to_contain_text("New alert: Local account created")

    other.get_by_role("button", name="Close whole incident").click()
    other.get_by_role("button", name="as a real attack").click()
    expect(page.locator(".incident")).to_contain_text("All closed.", timeout=5_000)
    page.get_by_text("History", exact=True).click()
    expect(page.locator("article")).to_contain_text("Sam")
    page.get_by_role("button", name="Disable").click()
    expect(page.get_by_text("Sam can no longer sign in")).to_be_visible()
    other.reload()
    expect(other.get_by_role("heading", name="Sign in to PipeSentinel")).to_be_visible()
    other.close()
