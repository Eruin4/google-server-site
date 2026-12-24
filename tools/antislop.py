#!/usr/bin/env python3
"""Configurable, offline source hygiene checks. Diagnostics never include source text."""

import argparse
import ast
import fnmatch
import io
import json
from pathlib import Path
import re
import sys
import tokenize


def blank(text):
    return ''.join('\n' if c == '\n' else ' ' for c in text)


def comments_and_code(source, language):
    comments = []
    code = list(source)

    def add(start, end, content):
        comments.append((start, content))
        code[start:end] = blank(source[start:end])

    if language == 'python':
        offsets = [0]
        for line in source.splitlines(keepends=True):
            offsets.append(offsets[-1] + len(line))
        try:
            for token in tokenize.generate_tokens(io.StringIO(source).readline):
                if token.type == tokenize.COMMENT:
                    start = offsets[token.start[0] - 1] + token.start[1]
                    end = offsets[token.end[0] - 1] + token.end[1]
                    add(start, end, token.string[1:])
        except (tokenize.TokenError, IndentationError) as error:
            raise ValueError('unable to tokenize Python source') from error
        return comments, ''.join(code)

    i = 0
    quote = None
    while i < len(source):
        char = source[i]
        if quote:
            if char == '\\' and quote != "'":
                i += 2
                continue
            if char == quote:
                quote = None
            i += 1
            continue
        if source.startswith('<!--', i) and language == 'html':
            end = source.find('-->', i + 4)
            end = len(source) if end < 0 else end + 3
            add(i, end, source[i + 4:end - 3])
            i = end
        elif source.startswith('/*', i) and language in ('css', 'html', 'javascript'):
            end = source.find('*/', i + 2)
            end = len(source) if end < 0 else end + 2
            add(i, end, source[i + 2:end - 2])
            i = end
        elif (source.startswith('//', i) and language == 'javascript') or (
            char == '#' and language in ('shell', 'yaml', 'nginx')
            and (i == 0 or source[i - 1].isspace() or source[i - 1] == ';')
        ):
            end = source.find('\n', i)
            end = len(source) if end < 0 else end
            width = 2 if source.startswith('//', i) else 1
            if not (i == 0 and source.startswith('#!', i)):
                add(i, end, source[i + width:end])
            i = end
        elif char in ('"', "'", '`'):
            quote = char
            i += 1
        else:
            i += 1
    return comments, ''.join(code)


def check_file(path, root, config):
    source = path.read_text(encoding='utf-8')
    language = config['languages'][path.suffix.lower()]
    comments, code = comments_and_code(source, language)
    comments = [(start, re.sub(config['comment_prefix_pattern'], lambda m: blank(m.group()), text))
                for start, text in comments]
    ignored = set()
    for start, comment in comments:
        if config['ignore_marker'] in comment:
            first = source.count('\n', 0, start) + 1
            last = first + comment.count('\n')
            ignored.update(range(first, last + 1))
            if not source[source.rfind('\n', 0, start) + 1:start].strip():
                ignored.add(last + 1)
    findings = {}
    name = path.relative_to(root).as_posix()

    def emit(rule, line):
        if line in ignored:
            return
        item = dict(file=name, line=line, rule=rule['id'], severity=rule['severity'],
                    message=rule['message'])
        if 'kind' in rule:
            item['kind'] = rule['kind']
        findings[(line, rule['id'], rule.get('kind'))] = item

    for rule in config['rules']:
        if language not in rule.get('languages', [language]):
            continue
        if rule['scope'] == 'comment':
            targets = [(start, text) for start, text in comments
                       if not re.search(config['license_pattern'], text)]
        else:
            targets = [(0, source if rule['scope'] == 'source' else code)]
        for offset, text in targets:
            for match in re.finditer(rule['pattern'], text):
                if rule.get('kind') == 'credential-literal' and re.search(
                    config['safe_literal_pattern'], (match.group('value') or match.group('bare'))
                ):
                    continue
                position = match.start() + len(match.group()) - len(match.group().lstrip())
                line = source.count('\n', 0, offset) + text.count('\n', 0, position) + 1
                emit(rule, line)

    if language == 'python':
        structural = {r['id']: r for r in config['structural_rules']}
        try:
            tree = ast.parse(source)
        except SyntaxError as error:
            raise ValueError('unable to parse Python source') from error
        opts = config['python']
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                body = list(node.body)
                if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
                    body = body[1:]
                decorators = {ast.unparse(d).split('.')[-1] for d in node.decorator_list}
                if decorators.intersection(opts['abstract_decorators']):
                    continue
                stub = len(body) == 1 and (
                    type(body[0]).__name__ in opts['stub_nodes']
                    or isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and body[0].value.value is Ellipsis
                    or isinstance(body[0], ast.Raise) and isinstance(body[0].exc, (ast.Name, ast.Call)) and (
                        ast.unparse(body[0].exc).split('(')[0] in opts['exceptions']
                    )
                    or node.name in opts['stub_function_names'] and isinstance(body[0], ast.Return)
                )
                parent_protocol = any(isinstance(parent, ast.ClassDef) and node in parent.body and any(
                    ast.unparse(base).split('.')[-1] in opts['interface_bases'] for base in parent.bases
                ) for parent in ast.walk(tree))
                if stub and not parent_protocol:
                    emit(structural['stub-body'], body[0].lineno)
            if isinstance(node, ast.ExceptHandler):
                if all(isinstance(part, ast.Pass) for part in node.body):
                    emit(structural['empty-handler'], node.lineno)
                elif len(node.body) == 1 and isinstance(node.body[0], ast.Return) and (
                    node.body[0].value is None or type(node.body[0].value).__name__ in opts['fallback_nodes']
                ):
                    emit(structural['silent-fallback'], node.lineno)
            if isinstance(node, (ast.If, ast.While)) and isinstance(node.test, ast.Constant) and not node.test.value and node.body:
                emit(structural['dead-code'], node.body[0].lineno)
            for field in ('body', 'orelse', 'finalbody'):
                body = getattr(node, field, None)
                if not isinstance(body, list):
                    continue
                for previous, current in zip(body, body[1:]):
                    if type(previous).__name__ in opts['terminal_nodes']:
                        emit(structural['dead-code'], current.lineno)
    return list(findings.values())


def scan(target, config):
    root = target if target.is_dir() else target.parent
    candidates = sorted(target.rglob('*')) if target.is_dir() else [target]
    findings = []
    for path in candidates:
        if path.is_symlink() or not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        if any(fnmatch.fnmatch(relative, pattern) for pattern in config['exclude']):
            continue
        if path.suffix.lower() in config['languages']:
            findings.extend(check_file(path, root, config))
    return sorted(findings, key=lambda item: (item['file'], item['line'], item['rule'], item.get('kind', '')))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('path', type=Path)
    parser.add_argument('--config', type=Path, default=Path(__file__).with_suffix('.json'))
    parser.add_argument('--json', action='store_true', help='emit a JSON array without source snippets')
    parser.add_argument('--strict', action='store_true', help='also exit 1 for warnings')
    args = parser.parse_args()
    try:
        if not args.path.exists():
            raise OSError('target does not exist')
        config = json.loads(args.config.read_text())
        findings = scan(args.path, config)
    except (OSError, ValueError, KeyError, re.error):
        print('antislop: unable to read or parse target/configuration', file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        for item in findings:
            print(f"{item['file']}:{item['line']}:{item['rule']}:{item['message']}")
    return int(any(item['severity'] == 'error' or args.strict for item in findings))


if __name__ == '__main__':
    sys.exit(main())
