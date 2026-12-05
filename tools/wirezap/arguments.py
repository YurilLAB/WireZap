"""Command-line parsing for commands that handle private evidence."""

import argparse


class ReportArgumentParser(argparse.ArgumentParser):
    def __init__(self, module, *, description):
        super().__init__(
            prog=f"python3 -m {module}", description=description, allow_abbrev=False
        )

    def error(self, message):
        # argparse includes raw arguments in messages for unknown flags and attached values.
        self.usage_error("invalid arguments. Use --help for the supported options.")

    def usage_error(self, hint):
        """Show a fixed instruction supplied by the command."""
        super().error(hint)
