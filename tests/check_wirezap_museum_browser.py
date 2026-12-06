"""Exercise ordinary visitor controls using Selenium Firefox inside tests/with_loopback_only.py."""

import argparse
import os
from pathlib import Path

from fixture_wirezap_museum import HELD_OUT, PUBLIC_ROUTES, ROUTES, museum_site


def check_visit(driver, site, omitted):
    from selenium.webdriver.common.by import By
    from selenium.webdriver.common.keys import Keys
    from selenium.webdriver.support.ui import WebDriverWait

    wait = WebDriverWait(driver, 5)

    def link(label):
        driver.find_element(By.LINK_TEXT, label).click()

    def heading(text):
        wait.until(lambda d: d.find_element(By.TAG_NAME, "h1").text == text)

    def summary(label):
        element = driver.find_element(By.XPATH, f"//summary[.='{label}']")
        element.send_keys(Keys.ENTER)
        assert element.find_element(By.XPATH, "..").get_dom_attribute("open") is not None

    def open_and_close_button(label, link_label, dynamic=False):
        button = driver.find_element(By.XPATH, f"//button[.='{label}']")
        target = (By.LINK_TEXT, link_label)
        panel = driver.find_element(By.ID, button.get_dom_attribute("aria-controls"))
        assert button.get_dom_attribute("aria-expanded") == "false" and not panel.is_displayed()
        if dynamic:
            assert not panel.find_elements(By.CSS_SELECTOR, "a")
        for expanded in ("true", "false", "true"):
            button.send_keys(Keys.ENTER)
            wait.until(lambda d: button.get_dom_attribute("aria-expanded") == expanded)
            assert panel.is_displayed() == (expanded == "true")
        assert len(driver.find_elements(*target)) == 1
        link(link_label)

    driver.get(site.base + "/")
    heading("Harbour Street Museum")
    link("Visit")
    summary("Getting here without steps")
    link("level route to the Quay Street door")
    heading("Step-free arrival")
    link("Visit")
    link("quiet hours guide")
    heading("Quiet hours")

    link("Learning")
    summary("Resources for teachers")
    link("Prepare a river gallery visit")
    heading("River gallery teaching notes")
    link("What’s on")
    link("Friday gallery talk")
    heading("Reading the harbour signals")
    link("What’s on")
    open_and_close_button("Saturday workshop times", "Making a tide-table print")
    heading("Making a tide-table print")
    link("collection catalogue")
    heading("Collection catalogue")
    assert driver.current_url == site.collection_base + "/"
    object_label = "Read the object record for the tide-table block"
    if omitted:
        assert not driver.find_elements(By.LINK_TEXT, object_label)
    else:
        link(object_label)
        heading("Tide-table printing block")
        link("Catalogue")

    link("Collection stories")
    open_and_close_button("Signal trail stops", "Flags at the river bend", dynamic=True)
    heading("Flags at the river bend")
    link("pilot’s pocket log")
    heading("Pilot’s pocket log")
    link("Museum home")
    link("Exhibitions")
    link("Between two tides")
    heading("Between two tides")
    link("pilot’s pocket log")
    heading("Pilot’s pocket log")

    arrivals = site.arrivals()
    requests = {ROUTES.get((origin, event.path)) for origin, event in arrivals}
    assert HELD_OUT.isdisjoint(requests) and (not omitted or "tide-block" not in requests)
    visits = {ROUTES[origin, event.path] for origin, event in arrivals
              if event.destination == "document" and event.status == 200 and event.method == "GET"}
    expected = PUBLIC_ROUTES - ({"tide-block"} if omitted else set())
    assert visits == expected, f"Missing documents: {sorted(expected - visits)}, unexpected: {sorted(visits - expected)}"
    assert not driver.get_cookies()
    print(f"Object link {'removed' if omitted else 'present'}: {len(visits)} observed documents; no brochure visit.")


def main():
    from selenium.webdriver import Firefox, FirefoxOptions
    from selenium.webdriver.firefox.service import Service

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firefox", type=Path, required=True)
    parser.add_argument("--geckodriver", type=Path, required=True)
    args = parser.parse_args()
    namespace = Path("/proc/self/ns/net")
    if not __debug__ or not namespace.is_symlink() or os.environ.get("WIREZAP_LOOPBACK_NETNS") != os.readlink(namespace):
        raise SystemExit("Run without -O under tests/with_loopback_only.py.")
    options = FirefoxOptions()
    options.binary_location = str(args.firefox.resolve(strict=True))
    options.add_argument("-headless")
    options.set_preference("network.proxy.type", 0)
    options.set_preference("network.dns.localDomains", "museum.localhost,collections.museum.localhost")
    # Give both editions a new browser profile and two new servers.
    for omitted in (False, True):
        service = Service(executable_path=str(args.geckodriver.resolve(strict=True)))
        with museum_site(named_hosts=True, omit_object_link=omitted) as site, Firefox(service=service, options=options) as driver:
            check_visit(driver, site, omitted)


if __name__ == "__main__":
    main()
