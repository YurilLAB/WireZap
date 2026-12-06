import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import yaml


DOCKER = Path(__file__).resolve().parents[1]


class TestWebswing(unittest.TestCase):
    def test_download_secret_is_confined_to_a_clean_fetch_stage(self):
        for name in ("stable", "live", "weekly"):
            with self.subTest(image=name):
                source = (DOCKER / f"Dockerfile-{name}").read_text()
                stages = re.split(r"^FROM ", source.replace("\\\n", " "), flags=re.M)[1:]
                secret_stages = [stage for stage in stages if "type=secret" in stage]
                self.assertEqual(len(secret_stages), 1)
                fetch = secret_stages[0]
                self.assertRegex(fetch.splitlines()[0],
                                 r"^--platform=\$BUILDPLATFORM curlimages/curl:[^@ ]+@sha256:[0-9a-f]{64} AS webswing-download$")
                self.assertEqual(len(re.findall(r"^RUN ", fetch, re.M)), 1)
                self.assertNotRegex(fetch, r"(?m)^(?:COPY|ADD) ")
                self.assertIn("id=webswing_key,required=true", fetch)
                self.assertNotIn("unzip", fetch)
                self.assertTrue(any("from=webswing-download" in stage and "unzip" in stage
                                    for stage in stages if stage != fetch))

    def test_addons_are_built_before_entering_the_publisher_job(self):
        workflow = DOCKER.parent / ".github/workflows/release-test-docker.yml"
        jobs = yaml.safe_load(workflow.read_text())["jobs"]
        build = jobs["build-addons"]
        publish = jobs["publish"]
        self.assertEqual(publish["needs"], "build-addons")
        self.assertEqual(build["permissions"], {"contents": "read"})
        self.assertEqual(build["if"], publish["if"])
        self.assertEqual(publish["if"], "github.repository == 'zaproxy/zaproxy'")
        self.assertNotIn("secrets.", str(build))
        self.assertNotIn("./gradlew", str(publish))
        upload = next(step for step in build["steps"]
                      if step.get("uses", "").startswith("actions/upload-artifact@"))
        download = next(step for step in publish["steps"]
                        if step.get("uses", "").startswith("actions/download-artifact@"))
        self.assertEqual(upload["with"]["name"], download["with"]["name"])
        self.assertTrue(upload["with"]["path"].endswith("/*.zap"))
        docker_build = next(step for step in publish["steps"]
                            if step.get("uses", "").startswith("docker/build-push-action@"))
        self.assertEqual(docker_build["with"]["build-contexts"].strip(),
                         "addons=" + download["with"]["path"])

    def test_launcher_keeps_options_out_of_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            webswing = root / "webswing"
            (webswing / "server").mkdir(parents=True)
            (webswing / "webswing-server.war").touch()
            (webswing / "server" / "webswing-jetty-launcher.jar").touch()
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name, script in {"xvfb-run": "exit 0", "java": 'printf "%s" "$WEBSWING_LAUNCH_ARGS" > "$TEST_CAPTURE"',
                                 "ldconfig": "echo 'libXext libXi libXtst libXrender'"}.items():
                exe = bin_dir / name
                exe.write_text("#!/bin/sh\n" + script + "\n")
                exe.chmod(0o755)

            # Relocate the container's fixed installation path for the host-side smoke test.
            launcher = root / "zap-webswing.sh"
            launcher.write_text((DOCKER / launcher.name).read_text().replace(
                "export HOME=/zap/webswing", 'export HOME="$TEST_WEBSWING_DIR"'))
            capture = root / "capture"
            template = (DOCKER / "webswing.config").read_text()
            config = webswing / "webswing.config"
            env = {**os.environ, "PATH": os.pathsep.join([str(bin_dir), os.environ["PATH"]]),
                   "JAVA_HOME": str(root), "TEST_WEBSWING_DIR": str(webswing),
                   "TEST_CAPTURE": str(capture)}
            variable = "${WEBSWING_LAUNCH_ARGS}"
            for original_arg, expected_arg in ((variable, variable), ("ZAP_OPTS", variable),
                                               ("-port 9099", "-port 9099")):
                initial = template.replace(variable, original_arg)
                config.write_text(initial)
                for options in ('-config api.key="fixture-only-value&one;two"', "-port 8123", ""):
                    with self.subTest(original_arg=original_arg, options=options):
                        result = subprocess.run(["sh", str(launcher), "run"], check=True,
                                                capture_output=True, text=True,
                                                env={**env, "ZAP_WEBSWING_OPTS": options})
                        if options:
                            self.assertEqual(capture.read_text(), options)
                        else:
                            self.assertTrue(capture.read_text().startswith("-host 0.0.0.0 -port 8090"))
                        args = json.loads(config.read_text())["/zap"]["swingConfig"]["launcherConfig"]["args"]
                        self.assertEqual(args, expected_arg)
                        if original_arg != "ZAP_OPTS":
                            self.assertEqual(config.read_text(), initial)
                        self.assertNotIn("fixture-only-value", config.read_text() + result.stdout
                                         + result.stderr + (webswing / "webswing.out").read_text())
