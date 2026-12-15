"""Palette for human-readable Runner console output."""

from rich.console import Console
from rich.theme import Theme

SUITE_THEME = Theme(
    {
        "cyan": "cyan",
        "yellow": "yellow",
        "green": "bright_green",
        "red": "bright_red",
    }
)


def operator_console() -> Console:
    return Console(theme=SUITE_THEME)
