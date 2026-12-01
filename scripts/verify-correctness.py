#!/usr/bin/env python3
"""Offline repository invariants; workflow syntax is checked by actionlint."""
from html.parser import HTMLParser
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = 'https://github.com/nhatminh06/aegis.git'
# Historical command output and audit observations retain the old name.
HISTORICAL = {'docs/decisions/0009-minimize-runtime-git-credentials.md'}
NEGATIVE_FIXTURES = {'scripts/tests/test_verify_correctness.py'}
OLD_URL = re.compile(r'(?:github\.com/nhatminh06/aeigs(?:[/.\s`"<]|$)|'
                     r'githubusercontent\.com/nhatminh06/aeigs/|'
                     r'nhatminh06\.github\.io/aeigs(?:/|$))')


def reference_errors(name, text):
    errors = []
    if name not in HISTORICAL | NEGATIVE_FIXTURES and not name.startswith('docs/audits/') and OLD_URL.search(text):
        errors.append('active reference uses the historical repository name')
    if name.startswith('clusters/') and name.endswith('.yaml'):
        for document in re.split(r'^---\s*$', text, flags=re.M):
            if re.search(r'^kind: GitRepository\s*$', document, re.M):
                urls = re.findall(r'^  url: (\S+)\s*$', document, re.M)
                if urls != [CANONICAL]:
                    errors.append('Flux GitRepository must use the canonical HTTPS source')
    return errors


def workflow_errors(text, name='repo-security.yml'):
    errors = []
    if not re.search(r'^permissions:', text, re.M):
        errors.append('workflow must declare default token permissions')
    if name.endswith('repo-security.yml') and not re.search(r'^permissions:\n  contents: read\s*$', text, re.M):
        errors.append('repository validation must declare contents: read')
    if not name.endswith('pages.yml') and re.search(r'^\s+\S+: write\s*$', text, re.M):
        errors.append('repository validation must not request write permissions')
    # Checkout is a step; stop at the next step/job before inspecting with.
    for match in re.finditer(r'^      - .*?(?:\n(?!      - |  \S)[^\n]*)*$', text, re.M):
        if 'uses: actions/checkout@' in match[0] and not re.search(r'^          persist-credentials: false\s*$', match[0], re.M):
            errors.append('checkout must disable credential persistence')
    for action in re.findall(r'^\s*(?:- )?uses: (\S+)', text, re.M):
        if not action.startswith('./') and not re.fullmatch(r'[^@]+@[a-f0-9]{40}', action):
            errors.append('remote action must use an immutable commit SHA')
    return errors


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.targets = []

    def handle_starttag(self, tag, attrs):
        self.targets.extend(value for key, value in attrs if key in ('href', 'src') and value)


def local_link_errors(root, name, text):
    parser = Links()
    if name.endswith('.html'):
        parser.feed(text)
        targets = parser.targets
    else:
        # Ignore code fences; only rendered inline Markdown links/images.
        prose = re.sub(r'^```.*?^```[^\n]*$', '', text, flags=re.M | re.S)
        targets = re.findall(r'\[[^\]\n]*\]\(([^)\n]+)\)', prose)
        parser.feed(prose)
        targets += parser.targets
    errors = []
    for raw in targets:
        target = raw.strip().split(' "', 1)[0].strip('<>')
        url = urlsplit(target)
        if url.scheme or url.netloc:
            continue
        path = unquote(url.path)
        # Pages workflow copies this tracked image before uploading the site.
        if name == 'site/index.html' and path == 'architecture.png':
            resolved = root / 'docs/architecture/architecture.png'
        else:
            resolved = (root / name).parent / path if path else root / name
        if not resolved.exists():
            errors.append(f'broken local link: {target}')
        elif url.fragment and resolved.suffix in ('.md', '.html'):
            destination = resolved.read_text()
            anchors = set(re.findall(r'\bid=["\x27]([^"\x27]+)', destination))
            seen = {}
            for heading in re.findall(r'^#{1,6}\s+(.+?)\s*#*$', destination, re.M):
                slug = re.sub(r'[^\w -]', '', heading.lower()).replace(' ', '-')
                count = seen.get(slug, 0)
                seen[slug] = count + 1
                anchors.add(f'{slug}-{count}' if count else slug)
            if unquote(url.fragment) not in anchors:
                errors.append(f'broken local anchor: {target}')
    return errors


def main():
    names = subprocess.check_output(
        ['git', 'ls-files', '--cached', '--others', '--exclude-standard'],
        cwd=ROOT, text=True).splitlines()
    errors = []
    for name in sorted(set(names)):
        if name.endswith('.enc.yaml'):
            continue
        path = ROOT / name
        if not path.is_file():
            continue
        try:
            text = path.read_text()
        except UnicodeError:
            continue
        found = reference_errors(name, text)
        if name.startswith('.github/workflows/') and name.endswith(('.yml', '.yaml')):
            found += workflow_errors(text, name)
        if name.endswith(('.md', '.html')):
            found += local_link_errors(ROOT, name, text)
        errors.extend(f'{name}: {error}' for error in found)
    if errors:
        print('\n'.join(errors), file=sys.stderr)
        return 1
    print('PASS: canonical references, Flux sources, workflow controls, local link targets')
    return 0


if __name__ == '__main__':
    sys.exit(main())
