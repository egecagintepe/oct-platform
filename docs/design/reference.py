"""Run with Python Playwright and Chromium against Vite on port 5328."""

import os
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright

stamp = "2026-12-15T08:30:00Z"
sample = dict(
    id=1,
    canonical_value="example.org",
    defanged_value="example[.]org",
    obs_type="domain",
    state="unknown",
    confidence_band="low",
    evidence_count=0,
)
case = dict(id=1, title="Posta kutusu incelemesi", ticket_ref="SOC-104", status="open")
sample_value = "fixture"
fixtures = {
    "logs/analyze": dict(
        bytes_scanned=11, lines_scanned=1, match_count=0, egress_bytes=0, matches=[]
    ),
    "service-tokens": dict(token_once=sample_value),
    "automation/rules/1/simulate": dict(status="success", step_results=[]),
    "auth/login": dict(csrf_token=sample_value),
    "coverage": dict(
        observable_counts=dict(domain=82405, ipv4=34219, cidr=12240, sha256=5821, cve=1588),
        breakdown=dict(
            live_active_iocs=86293, historical_research_iocs=48402, context_only_records=1578
        ),
        coverage_gaps={
            "Alan adı istihbaratı": "Bir kaynak lisans incelemesi bekliyor.",
            "Geçmiş veriler": "İki kaynağın arşivi henüz içe aktarılmadı.",
        },
    ),
    "sources": dict(
        sources=[
            dict(
                id=str(i),
                name=name,
                enabled=True,
                license_status="approved",
                health_status="healthy" if i != 1 else "degraded",
                last_successful_fetch_at=stamp,
                export_policy="attributed",
                description="Örnek istihbarat kaynağı",
            )
            for i, name in enumerate(["CERT Polska", "URLhaus", "Spamhaus DROP", "CISA KEV"])
        ]
    ),
    "observables": dict(items=[sample]),
    "lookup": dict(
        **sample,
        match_kind="none",
        assessment=sample | dict(independent_lineage_count=0),
        evidence=[],
    ),
    "investigations": dict(investigations=[case]),
    "investigations/1": dict(investigation=case, items=[], notes=[]),
    "watchlists": dict(watchlists=[dict(id=1, name="Öncelikli alan adları")], hits=[]),
    "maintenance/status": dict(
        installed_version="1.0",
        security_status="Reviewed",
        sbom_components=94,
        update_channel="Stable",
        renovate_min_release_age_days=7,
        signing_status="Verified",
        feed_vs_software_separated=True,
    ),
    "graph/entities": dict(nodes=[], edges=[]),
    "vulnerabilities": dict(items=[]),
    "automation/rules": dict(
        rules=[
            dict(
                id=1,
                name="Liste eşleşmelerini bildir",
                trigger_type="watchlist",
                rule_key="review",
                version=1,
            )
        ]
    ),
    "detection/rules": dict(
        rules=[
            dict(
                id=1,
                name="Uç nokta incelemesi",
                rule_format="sigma",
                license_name="Internal",
                validation_ok=True,
                status="draft",
            )
        ]
    ),
    "audit-logs": dict(
        logs=[
            dict(
                id=1,
                actor_name="analyst",
                action="sign_in",
                target_type="session",
                target_id=12,
                entry_hash="ab12" * 16,
                created_at=stamp,
            )
        ]
    ),
    "normalize/preview": dict(valid=[sample], duplicate_count=0, invalid=[]),
    "lookup/bulk": dict(results=[]),
}
pages = (
    "command lookup explorer paste watchlists investigations logs automation "
    "integrations vulns detection feeds maintenance admin gallery"
).split()
errors = []


def respond(route):
    key = urlparse(route.request.url).path.split("/api/v1/")[-1]
    if key == "auth/login":
        fixtures["auth/me"] = dict(
            user=dict(username="analyst", role="admin"),
            preferences=dict(language="en", theme=theme),
        )
    route.fulfill(
        status=401 if key == "auth/me" and key not in fixtures else 200, json=fixtures.get(key, {})
    )


def capture(name):
    p.mouse.move(0, 0)
    p.wait_for_timeout(100)
    assert p.evaluate("document.documentElement.scrollWidth<=innerWidth"), name
    if not mobile:
        p.screenshot(
            path=str(out / (name + ".png")),
            full_page=name not in ("palette", "settings"),
            animations="disabled",
        )


with sync_playwright() as pw:
    b = pw.chromium.launch(executable_path=os.getenv("CHROMIUM"))
    for theme in ["mocha-light", "obsidian-dark"]:
        mobile = False
        out = Path(__file__).parent / "references" / theme
        fixtures.pop("auth/me", None)
        p = b.new_page(
            viewport=dict(width=1440, height=1000),
            locale="tr-TR",
            timezone_id="Europe/Istanbul",
            reduced_motion="reduce",
        )
        p.set_default_timeout(3000)
        p.on("pageerror", lambda e: errors.append(str(e)))
        p.route("**/api/v1/**", respond)
        p.goto("http://localhost:5328/")
        p.wait_for_selector(".login")
        if theme == "obsidian-dark":
            p.click(".icon")
        p.click(".login .row .btn")
        p.wait_for_selector("html[lang=en]")
        p.click(".login .row .btn")
        p.wait_for_selector("html[lang=tr]")
        assert p.title().startswith("OCT")
        assert p.inner_text(".brand")=="OCT"
        capture("login")
        p.fill("[name=username]", "analyst")
        p.fill("[name=password]", "fixture")
        p.click(".btn-primary")
        for mobile in [False, True]:
            if mobile:
                p.set_viewport_size(dict(width=390, height=844))
            for i, name in enumerate(pages):
                if mobile:
                    p.click(".mobile")
                p.locator(("dialog" if mobile else "aside") + " .nav-btn").nth(i).click()
                p.wait_for_selector("main h2")
                capture(name)
                if name == "command":
                    p.click("main .btn")
                    p.locator(".bar").nth(1).click()
                    assert p.locator(".bar").nth(1).get_attribute("aria-pressed") == "true"
                if name == "lookup":
                    if mobile:
                        p.wait_for_selector("main .badge")
                        p.click("main [aria-label=Temizle]")
                    p.wait_for_selector(".lens")
                    p.fill("main input", "example")
                    p.click("main [aria-label=Temizle]")
                    assert p.input_value("main input") == ""
                    p.fill("main input", "example.org")
                    p.press("main input", "Enter")
                    p.wait_for_selector("main .badge")
                    capture("result")
                if name == "explorer":
                    p.locator(".spacing button").last.click()
                    assert p.locator("main table").get_attribute("data-compact") == "true"
                    p.select_option("select", "domain")
                    p.fill("main input", "example")
                if name == "investigations":
                    p.click("button:has-text('Aç')")
                    p.click("text=Kapat")
                if name == "paste":
                    p.fill("textarea", "example.org")
                    p.click("main .btn-primary")
                    p.wait_for_selector("main table")
                if name == "watchlists":
                    p.fill("form input", "Example")
                    p.click("form button")
                    p.click("text=Gösterge ekle")
                    p.fill("input[placeholder^=İzlenecek]", "example.org")
                    p.get_by_role("button", name="Ekle", exact=True).click()
                if name == "logs":
                    p.set_input_files(
                        "input[type=file]",
                        dict(name="example.log", mimeType="text/plain", buffer=b"example.org"),
                    )
                    p.wait_for_selector("main table")
                if name == "vulns":
                    p.fill("main input", "CVE")
                if name == "feeds":
                    for label in ["Geçmiş", "Eşitle", "Devre dışı bırak", "Kapat"]:
                        p.locator("main button", has_text=label).first.click()
                if name == "detection":
                    p.select_option("main select", "yara")
                    p.select_option("main select", "sigma")
                    p.fill("main input", "Example")
                    p.click("form button")
                    p.click("button:has-text('Onayla')")
                if name == "automation":
                    p.click("text=Deneme çalıştır")
                if name == "integrations":
                    for button in p.locator(".format").all():
                        button.click()
                    p.fill("main input", "fixture")
                    p.click("main .btn-primary")
                    p.wait_for_selector(".notice")
                if name == "gallery":
                    p.click("text=Pencere aç")
                    p.keyboard.press("Escape")
                    p.click("text=Bildirim göster")
            p.click("header [aria-label='Temayı değiştir']")
            p.click("header [aria-label='Temayı değiştir']")
            if mobile:
                p.click(".mobile")
            p.locator(("dialog" if mobile else "aside") + " .nav-btn").first.click()
            p.click("[aria-label=Ayarlar]")
            capture("settings")
            p.click("dialog .btn")
            p.wait_for_selector("html[lang=en]")
            assert p.inner_text("main h2") == "Command Center"
            p.click("dialog .btn")
            p.wait_for_selector("html[lang=tr]")
            p.keyboard.press("Escape")
            p.keyboard.press("Control+k")
            p.wait_for_selector("dialog input")
            assert p.locator("dialog input").evaluate("el=>el===document.activeElement")
            capture("palette")
            p.fill("dialog input", "example.org")
            p.press("dialog input", "Enter")
            p.wait_for_selector("main .badge")
            p.route(
                "**/api/v1/lookup",
                lambda r: r.fulfill(status=400, json=dict(detail="Fixture error")),
            )
            p.fill("main input", "invalid")
            p.click("main .btn-primary")
            p.wait_for_selector("main .danger")
            p.unroute("**/api/v1/lookup")
            assert not errors, errors
            print(theme, mobile, "passed")
        p.emulate_media(reduced_motion="no-preference")
        p.click(".mobile")
        p.locator("dialog .nav-btn").nth(1).click()
        p.wait_for_timeout(600)
        p.click("main [aria-label=Temizle]")
        p.wait_for_timeout(600)
        before = p.locator(".iris").evaluate("el=>getComputedStyle(el).transform")
        p.fill("main input", "example.org")
        p.wait_for_timeout(600)
        assert before != p.locator(".iris").evaluate("el=>getComputedStyle(el).transform")
        assert p.locator("main").evaluate("el=>getComputedStyle(el).opacity==='1'")
        p.click(".mobile")
        p.click("dialog .btn")
        p.wait_for_selector(".login")
        assert p.evaluate("document.documentElement.scrollWidth<=innerWidth")
        p.close()
    b.close()
