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
# A placeholder standing for the whole value of one of these is a resource's URL.
RESOURCE_VALUE = re.compile(r"""(--(?:site-resource|resource|url)(?:=|\s+)["']?)(<[^<>]*>)""")


def argv(command: str) -> list[str]:
    def url_for(found: re.Match[str]) -> str:
        return found[1] + URLS.setdefault(found[2], f"https://site{len(URLS)}.example.com")

    filled = RESOURCE_VALUE.sub(url_for, command)
    return shlex.split(re.sub(r"<[^<>]*>", "x", filled), comments=True)


def creating_blocks(path: str) -> list[tuple[str, list[list[str]]]]:
    return [
        (heading, commands)
        for heading, commands in code_blocks(path)
        if any(command[1].startswith("create-") for command in commands if command[0] == "clients")
    ]


CREATING = [
    pytest.param(commands, id=f"{path}{heading}")
    for path in DOCS
    for heading, commands in creating_blocks(path)
]
ADDING_A_SITE = [
    commands
    for heading, commands in creating_blocks("docs/operations.md")
    if heading.startswith(NEW_SITE)
    and ["resources", "member-access"] in [command[:2] for command in commands]
]
INLINE_EXAMPLES = re.findall(
    r"예: `manage (clients create-public [^`]+)`", (ROOT / "docs/operations.md").read_text()
)


def run(commands: list[list[str]]) -> None:
    for command in commands:
        call_command(*command, stdout=io.StringIO())


@pytest.mark.parametrize("path", DOCS)
def test_the_docs_have_the_examples(path: str) -> None:
    """Not vacuous."""
    assert creating_blocks(path)


@pytest.mark.parametrize("commands", CREATING)
def test_a_code_block_that_creates_clients_runs(commands: list[list[str]]) -> None:
    run(commands)
    made = OAuthClient.objects.all()
    assert made
    assert all(app.site_resource is not None for app in made)


def test_the_operations_doc_has_the_inline_example_and_the_order_for_adding_a_site() -> None:
    assert INLINE_EXAMPLES
    assert ADDING_A_SITE


@pytest.mark.parametrize("example", INLINE_EXAMPLES)
def test_the_inline_example_of_a_public_client_runs(example: str) -> None:
    command = argv(example)
    url = next(part for part in command if "https://site" in part)
    Resource.objects.create(name="Site", url=url.removeprefix("--site-resource="))
    run([command])
    assert OAuthClient.objects.get().site_resource is not None


@pytest.mark.parametrize("commands", ADDING_A_SITE)
def test_the_order_for_adding_a_site_opens_it_to_members(commands: list[list[str]]) -> None:
    """The resource first, then the client with its link, then the opening."""
    first, *between, last = [" ".join(command[:2]) for command in commands]
    assert (first, last) == ("resources create", "resources member-access")
    assert any(step.startswith("clients create-") for step in between)
    run(commands)
    internal = Resource.objects.get(url=USERINFO_RESOURCE)
    apps = OAuthClient.objects.select_related("site_resource")
    assert apps
    assert all(client_accepts_members(app, ["openid"], internal) for app in apps)
