"""The client creation examples of the docs run as they are written (#244): every code block
that creates a client, with the resource it makes first, and the order for adding a site
(docs/operations.md). Only the management command part of each line is run; `<…>` placeholders
are filled in here.

The two files are not 「documents only」 for CI (`scripts/ci/docs_only.sh`).
"""

import io
import re
import shlex
from pathlib import Path

import pytest
from django.core.management import call_command

from oauth.models import Client as OAuthClient
from oauth.models import Resource
from services.members import client_accepts_members
from services.oidc import USERINFO_RESOURCE

pytestmark = pytest.mark.django_db

ROOT = Path(__file__).resolve().parents[2]
DOCS = ["docs/operations.md", "docs/resource-server-token-validation.md"]
NEW_SITE = "### 새 사이트 붙이기"
COMMAND = re.compile(
    r"(?:manage\.py|\$X)\s+"
    r"((?:resources create|resources member-access|clients create-confidential|"
    r"clients create-public)\b.*)"
)


def code_blocks(path: str) -> list[tuple[str, list[list[str]]]]:
    """(the heading it is under, the commands) of each code block of `path` that has any."""
    blocks: list[tuple[str, list[list[str]]]] = []
    block: list[list[str]] | None = None
    heading, pending = "", ""
    for raw in (ROOT / path).read_text().splitlines():
        line = raw.strip()
        if line.startswith("```"):
            if block is None:
                block = []
            else:
                if block:
                    blocks.append((heading, block))
                block = None
        elif block is None:
            if line.startswith("#"):
                heading = line
        else:
            pending += line.removesuffix("\\")
            if not line.endswith("\\"):
                found = COMMAND.search(pending)
                if found:
                    block.append(argv(found[1]))
                pending = ""
    return blocks


URLS: dict[str, str] = {}  # placeholder -> the same made-up URL wherever it stands


def argv(command: str) -> list[str]:
    def fill(placeholder: re.Match[str]) -> str:
        if placeholder[0].endswith("리소스 URL>"):
            return URLS.setdefault(placeholder[0], f"https://site{len(URLS)}.example.com")
        return "x"

    return shlex.split(re.sub(r"<[^<>]*>", fill, command), comments=True)


CREATING = [
    pytest.param(commands, id=f"{path}{heading}")
    for path in DOCS
    for heading, commands in code_blocks(path)
    if any(command[1].startswith("create-") for command in commands if command[0] == "clients")
]


def run(commands: list[list[str]]) -> None:
    for command in commands:
        call_command(*command, stdout=io.StringIO())


def test_the_docs_have_the_examples() -> None:
    """Not vacuous: the first deploy, forward auth, the local run, adding a site, and the
    token validation document."""
    assert len(CREATING) == 5


@pytest.mark.parametrize("commands", CREATING)
def test_a_code_block_that_creates_clients_runs(commands: list[list[str]]) -> None:
    run(commands)
    made = OAuthClient.objects.all()
    assert made
    assert all(app.site_resource is not None for app in made)


def test_the_inline_example_of_a_public_client_runs() -> None:
    text = (ROOT / "docs/operations.md").read_text()
    [example] = re.findall(r"예: `manage (clients create-public [^`]+)`", text)
    command = argv(example)
    url = next(part for part in command if part.startswith("https://site"))
    Resource.objects.create(name="Site", url=url.removeprefix("--site-resource="))
    run([command])
    assert OAuthClient.objects.get().site_resource is not None


def test_the_order_for_adding_a_site_opens_it_to_members() -> None:
    [commands] = [
        commands
        for heading, commands in code_blocks("docs/operations.md")
        if heading.startswith(NEW_SITE)
    ]
    assert [command[:2] for command in commands] == [
        ["resources", "create"],
        ["clients", "create-confidential"],
        ["resources", "member-access"],
    ]
    run(commands)
    app = OAuthClient.objects.select_related("site_resource").get()
    internal = Resource.objects.get(url=USERINFO_RESOURCE)
    assert client_accepts_members(app, ["openid"], internal)
