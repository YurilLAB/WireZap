// Open each URL in headless Chromium and report whether the page ran the exploit's alert().
//
//   node tests/check_wirezap_appbench_browser.cjs < urls.json > results.json
//
// The input is a JSON list of {"id": ..., "url": ...}; the output lists {"id": ..., "alerted": true|false}.
// test_wirezap_appbench.py uses it to check the XSS cases' labels in a real browser: every bug's exploit
// must run, and no fix's or decoy's may.
const { chromium } = require("playwright");

async function main() {
  const input = JSON.parse(require("fs").readFileSync(0, "utf8"));
  const options = process.env.WIREZAP_CHROME ? { executablePath: process.env.WIREZAP_CHROME } : {};
  const browser = await chromium.launch({ ...options, args: ["--no-sandbox"] });
  const results = [];
  try {
    for (const item of input) {
      const page = await browser.newPage();
      let alerted = false;
      page.on("dialog", async (dialog) => { alerted = true; await dialog.dismiss(); });
      try {
        await page.goto(item.url, { waitUntil: "load", timeout: 15000 });
        await page.waitForTimeout(400);
      } catch (error) {
        // A page that fails to load did not run the exploit.
      }
      results.push({ id: item.id, alerted });
      await page.close();
    }
  } finally {
    await browser.close();
  }
  process.stdout.write(JSON.stringify(results));
}

main().catch((error) => { console.error(error); process.exit(1); });
