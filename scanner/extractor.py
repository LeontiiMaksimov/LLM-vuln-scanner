"""
extractor.py - Pass 2: Tree-sitter AST parsing and function extraction.

WHAT THIS DOES:
    Parses every source file with tree-sitter, extracts every function
    with its body, signature, location, and structural context.
    Populates the `functions` table.

WHY TREE-SITTER (NOT REGEX):
    Real source code has nested braces (from if/for/while/switch), multiline
    macros, preprocessor directives, string literals containing braces,
    K&R-style function declarations in C, lambdas in C++, etc.

    Regex breaks on all of these. Tree-sitter understands the actual
    grammar of each language and produces a correct concrete syntax tree.

WHY WE EXTRACT call_sites HERE:
    The function body contains call_expression nodes that name what
    other functions are called. Recording these now (in JSON) lets Pass 3
    build the call graph without re-parsing.

PERFORMANCE:
    Tree-sitter parses ~50K LOC/second per CPU core. Parallelizable.
    The bottleneck for a 400K-line scan is ~10-30 seconds total.
"""

from __future__ import annotations
import ast
import json
import os
import re
import sqlite3
from typing import Optional

# tree-sitter grammars.
#
# Three install modes are supported, tried in this order:
#   1. Per-language wheels: `pip install tree-sitter-c tree-sitter-cpp ...`
#      This is what requirements.txt installs. Each wheel carries its
#      compiled grammar, so nothing is fetched at scan time and the API
#      (`module.language()`) has been stable across releases.
#   2. `tree-sitter-language-pack` 0.x or the legacy `tree-sitter-languages`
#      bundle, through their get_parser().
#   3. `tree-sitter-language-pack` 1.x/2.x, through get_language(). (Those
#      releases dropped get_parser(); with only that package installed and
#      no handling for it, every file used to parse to zero functions
#      without an error.)
#
# Grammars are resolved lazily on first use, so a missing grammar for a
# language that is not scanned never errors - and a missing grammar for
# one that IS scanned is reported loudly (see missing_grammars()).

from tree_sitter import Language, Node, Parser

# Cache of resolved parsers keyed by language identifier
_PARSER_CACHE: dict[str, Parser] = {}

_PER_LANG_MODULE = {
    'c': 'tree_sitter_c',
    'cpp': 'tree_sitter_cpp',
    'java': 'tree_sitter_java',
    'python': 'tree_sitter_python',
    'javascript': 'tree_sitter_javascript',
    'typescript': 'tree_sitter_typescript',
    'go': 'tree_sitter_go',
    'rust': 'tree_sitter_rust',
}


def _parser_from_language(language_object) -> Parser:
    if not isinstance(language_object, Language):
        language_object = Language(language_object)     # PyCapsule
    parser = Parser()
    parser.language = language_object
    return parser


def _load_parser(language: str) -> Optional[Parser]:
    import importlib

    # 1. Per-language wheel.
    module_name = _PER_LANG_MODULE.get(language)
    if module_name:
        try:
            module = importlib.import_module(module_name)
            # Most grammars expose language(); a few that ship several
            # dialects expose language_<name>() (typescript, php).
            factory = getattr(module, 'language', None) or \
                getattr(module, f'language_{language}')
            return _parser_from_language(factory())
        except Exception:
            pass

    # 2. Bundles with get_parser().
    for bundle in ('tree_sitter_language_pack', 'tree_sitter_languages'):
        try:
            parser = importlib.import_module(bundle).get_parser(language)
            if parser is not None:
                return parser
        except Exception:
            continue

    # 3. Newer language-pack releases: get_language() only.
    try:
        pack = importlib.import_module('tree_sitter_language_pack')
        return _parser_from_language(pack.get_language(language))
    except Exception:
        return None


def _get_parser(language: str) -> Optional[Parser]:
    """
    Resolve a tree-sitter parser for the given language.
    Returns None if no grammar is available - caller should skip the file.
    """
    if language not in _PARSER_CACHE:
        parser = _load_parser(language)
        if parser is None:
            return None
        _PARSER_CACHE[language] = parser
    return _PARSER_CACHE[language]


def missing_grammars(languages) -> list[str]:
    """Languages from `languages` for which no tree-sitter grammar loads."""
    return sorted(lang for lang in set(languages) if _get_parser(lang) is None)


def grammar_install_hint(languages) -> str:
    packages = " ".join(
        _PER_LANG_MODULE[lang].replace('_', '-') for lang in languages
        if lang in _PER_LANG_MODULE)
    return f"pip install {packages}" if packages else \
        "install a tree-sitter grammar for: " + ", ".join(languages)


# ─── Per-language AST node type configuration ────────────────
# These are the tree-sitter node type names that represent functions
# in each language's grammar. Different grammars use different names.

FUNC_NODES: dict[str, list[str]] = {
    'c': ['function_definition'],
    # Not template_declaration: it wraps a function_definition (found by
    # the walk anyway) or a whole class template, which is not a function.
    'cpp': ['function_definition'],
    'java': ['method_declaration', 'constructor_declaration'],
    'python': ['function_definition'],
    'javascript': ['function_declaration', 'method_definition',
                   'arrow_function', 'function_expression'],
    'typescript': ['function_declaration', 'method_definition',
                   'arrow_function', 'function_expression'],
    'go': ['function_declaration', 'method_declaration'],
    'rust': ['function_item'],
}

# Class/struct nodes - used to find the enclosing class for methods
CLASS_NODES: dict[str, list[str]] = {
    'c': ['struct_specifier'],
    'cpp': ['class_specifier', 'struct_specifier'],
    'java': ['class_declaration', 'interface_declaration', 'enum_declaration'],
    'python': ['class_definition'],
    'javascript': ['class_declaration'],
    'typescript': ['class_declaration', 'interface_declaration'],
    'go': ['type_declaration'],
    'rust': ['impl_item', 'trait_item'],
}

# Import/include nodes - extracted as file-level context
IMPORT_NODES: dict[str, list[str]] = {
    'c': ['preproc_include'],
    'cpp': ['preproc_include'],
    'java': ['import_declaration', 'package_declaration'],
    'python': ['import_statement', 'import_from_statement'],
    'javascript': ['import_statement'],
    'typescript': ['import_statement'],
    'go': ['import_declaration'],
    'rust': ['use_declaration'],
}

def get_parser_for(language: str):
    """
    Public alias for the lazy parser resolver defined at module top.
    Returns None if no grammar is available for the language - callers
    should skip the file rather than crash.
    """
    return _get_parser(language)


# ─── Extraction helpers ──────────────────────────────────────

# Declarators that wrap the function declarator: `char *f(...)`,
# `T &f(...)`, `(f)(...)`, `int f(...) [[attr]]`.
_DECLARATOR_WRAPPERS = (
    'pointer_declarator', 'parenthesized_declarator', 'reference_declarator',
    'attributed_declarator',
)


def _function_declarator(node: Node) -> Optional[Node]:
    """
    The function_declarator of a C/C++ function_definition. Wrapper
    declarators are unwrapped; tree-sitter-cpp gives reference_declarator
    no `declarator` field, so fall back to its last named child (a
    function returning `T&` used to come out as '<anonymous>').
    """
    declarator = node.child_by_field_name('declarator')
    for _ in range(16):
        if declarator is None or declarator.type not in _DECLARATOR_WRAPPERS:
            break
        inner = declarator.child_by_field_name('declarator')
        if inner is None:
            named = [c for c in declarator.named_children
                     if c.type.endswith('declarator') or c.type in (
                         'identifier', 'qualified_identifier')]
            inner = named[-1] if named else None
        declarator = inner
    if declarator is not None and declarator.type == 'function_declarator':
        return declarator
    return None


def extract_function_name(node: Node, source: bytes, lang: str) -> str:
    """
    Extract the function name from a function definition node.
    The exact path through the AST depends on the language grammar.
    """
    if lang in ('c', 'cpp'):
        # function_definition -> declarator -> function_declarator -> name,
        # possibly wrapped in pointer/reference/parenthesized declarators.
        declarator = _function_declarator(node)
        if declarator is not None:
            name_node = declarator.child_by_field_name('declarator')
            if name_node:
                return _clean_c_name(_node_text(name_node, source))
        declarator = node.child_by_field_name('declarator')
        if declarator is not None and declarator.type in (
                'operator_cast', 'qualified_identifier'):
            # Conversion operator: `operator bool() const`, `T::operator int()`.
            return _clean_c_name(_node_text(declarator, source).split('(')[0])

    elif lang in ('java', 'python', 'javascript', 'typescript', 'go', 'rust'):
        name_node = node.child_by_field_name('name')
        if name_node:
            return _node_text(name_node, source)

    return '<anonymous>'


def _clean_c_name(name: str) -> str:
    """
    `Foo:: Bar` -> `Foo::Bar`. An unknown macro before the return type
    (`static INLINE ret_t name(...)`) can make the grammar glue the
    return type onto the name; keep the last word. `operator new` and
    conversion operators are the only names with a space in them.
    """
    name = re.sub(r'\s*::\s*', '::', name.strip())
    if re.search(r'\boperator\b', name):
        return re.sub(r'\s+', ' ', name)
    return name.split()[-1] if name.split() else name


def extract_parameters(node: Node, source: bytes, lang: str) -> str:
    """Extract parameter list as raw text. Used for signatures in prompts."""
    if lang in ('c', 'cpp'):
        declarator = _function_declarator(node)
        if declarator is not None:
            params = declarator.child_by_field_name('parameters')
            if params:
                return _node_text(params, source)
    else:
        params = node.child_by_field_name('parameters')
        if params:
            return _node_text(params, source)

    return '()'


def find_enclosing_class(node: Node, source: bytes, lang: str) -> Optional[str]:
    """Walk up the AST to find the enclosing class/struct name (if any)."""
    class_types = CLASS_NODES.get(lang, [])
    parent = node.parent
    while parent:
        if parent.type in class_types:
            name_node = parent.child_by_field_name('name')
            if name_node:
                return _node_text(name_node, source)
        parent = parent.parent
    return None


def _iter_nodes(root: Node):
    """
    Every node under `root`, depth-first in source order. Iterative: a
    long else-if chain or a long `a + b + ...` nests deeper than Python's
    recursion limit, and a RecursionError used to cost every function in
    the file.
    """
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def extract_imports(root: Node, source: bytes, lang: str) -> str:
    """Extract all import/include statements from the file."""
    import_types = set(IMPORT_NODES.get(lang, []))
    if not import_types:
        return ''

    imports: list[str] = []
    for node in _iter_nodes(root):
        if node.type in import_types:
            text = _node_text(node, source).strip()
            if text:
                imports.append(text)
    return '\n'.join(imports[:100])  # Cap at 100 imports for memory


def extract_call_sites(node: Node, source: bytes) -> list[str]:
    """
    Extract all function call names within a function body.

    For our purposes, we only need the called function NAME, not the
    fully-qualified resolution (which we do later in callgraph.py).

    Strips object/receiver prefixes:
        obj.method()    → method
        ns::func()      → func
        ptr->method()   → method
    """
    calls: list[str] = []
    for n in _iter_nodes(node):
        if n.type == 'call_expression':
            func = n.child_by_field_name('function')
            if func:
                text = _node_text(func, source)
                # Strip qualifiers
                for sep in ('.', '::', '->'):
                    if sep in text:
                        text = text.rsplit(sep, 1)[-1]
                # Skip method-on-result chains like foo()()
                text = text.split('(')[0].strip()
                if text and text.isidentifier():
                    calls.append(text)

    # Deduplicate while preserving order (some functions call same callee
    # multiple times - we only need to record the relationship once)
    seen = set()
    unique = []
    for c in calls:
        if c not in seen:
            seen.add(c)
            unique.append(c)
    return unique


# ─── Preprocessor conditionals ───────────────────────────────
#
# tree-sitter parses C/C++ without running the preprocessor. Code such as
#
#     #ifdef HAVE_FCHMOD
#         if (fchmod(fd, mode)) {
#     #else
#         if (chmod(path, mode)) {
#     #endif
#
# has two opening braces for one closing brace as far as the grammar can
# tell, and the parse of everything after it degrades into ERROR nodes:
# on openssh-portable this lost scp.c's sink(), glob.c's globtilde() and
# others, silently. When a C/C++ parse has errors the file is parsed a
# second time with one branch of each conditional kept and the rest (and
# the directive lines themselves) blanked to spaces. Blanking keeps every
# byte offset and line number, so function bodies are still cut from the
# ORIGINAL text, alternative branches included.

_PP_CONDITIONAL = re.compile(
    rb'^[ \t]*#[ \t]*(ifdef|ifndef|if|elifdef|elifndef|elif|else|endif)\b(.*)$')

_AST_ALLOWED = (
    ast.Expression, ast.BoolOp, ast.And, ast.Or, ast.UnaryOp, ast.Not,
    ast.USub, ast.UAdd, ast.Invert, ast.BinOp, ast.Add, ast.Sub, ast.Mult,
    ast.FloorDiv, ast.Mod, ast.LShift, ast.RShift, ast.BitAnd, ast.BitOr,
    ast.BitXor, ast.Compare, ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt,
    ast.GtE, ast.Constant,
)


def _eval_int_expr(text: str) -> Optional[int]:
    """Value of an integer expression in Python syntax, or None."""
    try:
        tree = ast.parse(text, mode='eval')
    except (SyntaxError, ValueError):
        return None
    for node in ast.walk(tree):
        if not isinstance(node, _AST_ALLOWED):
            return None
        if isinstance(node, ast.Constant) and not isinstance(node.value, int):
            return None
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.LShift, ast.Pow)):
            return None     # no 1 << 10**9 surprises
    try:
        return int(eval(compile(tree, '<pp>', 'eval'), {'__builtins__': {}}, {}))
    except Exception:
        return None


def _pp_condition(kind: str, expr: str, is_cpp: bool) -> Optional[bool]:
    """
    Truth of a conditional directive when it can be known without the
    build configuration: `#if 0`/`#if 1`, and tests of __cplusplus (known
    from the grammar the file is parsed with). None otherwise.
    """
    expr = re.sub(r'/\*.*?\*/|//.*', ' ', expr).strip()
    if kind in ('ifdef', 'ifndef', 'elifdef', 'elifndef'):
        if expr.split()[:1] != ['__cplusplus']:
            return None
        return is_cpp if kind in ('ifdef', 'elifdef') else not is_cpp
    mentions_cpp = '__cplusplus' in expr
    expr = re.sub(r'\bdefined\s*\(\s*__cplusplus\s*\)|\bdefined\s+__cplusplus\b',
                  '1' if is_cpp else '0', expr)
    expr = re.sub(r'\b__cplusplus\b', '201703' if is_cpp else '0', expr)
    if not mentions_cpp and re.search(
            r'[A-Za-z_]', re.sub(r'\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]*\b', '', expr)):
        return None     # depends on the build configuration
    values = set()
    # Other macros are unknown: evaluate with all of them 0 and all 1; if
    # both agree, the outcome does not depend on them.
    for unknown in ('0', '1'):
        t = re.sub(r'\bdefined\s*\(\s*\w+\s*\)|\bdefined\s+\w+', unknown, expr)
        t = re.sub(r'\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]*\b', r'\1', t)
        t = re.sub(r'\b[A-Za-z_]\w*\b', unknown, t)
        t = t.replace('&&', ' and ').replace('||', ' or ').replace('/', '//')
        t = re.sub(r'!(?!=)', ' not ', t)
        value = _eval_int_expr(t)
        if value is None:
            return None
        values.add(bool(value))
    return values.pop() if len(values) == 1 else None


def blank_inactive_branches(source: bytes, is_cpp: bool) -> bytes:
    """
    `source` with one branch of every #if/#ifdef/#ifndef kept and the
    others, and every conditional directive line, replaced by spaces.
    The kept branch is the first one not known to be false (see
    _pp_condition). Same length, same line numbers.
    """
    lines = source.split(b'\n')
    out: list[bytes] = []
    # Per open conditional: [parent_active, a_branch_was_taken]
    stack: list[list[bool]] = []
    active = True
    i = 0
    while i < len(lines):
        line = lines[i]
        m = _PP_CONDITIONAL.match(line)
        if m is None:
            out.append(line if active else _spaces(line))
            i += 1
            continue
        # A directive may continue over backslash-newlines.
        j = i
        while lines[j].rstrip(b'\r').endswith(b'\\') and j + 1 < len(lines):
            j += 1
        kind = m.group(1).decode()
        expr = b' '.join([m.group(2)] + [l.rstrip(b'\\') for l in lines[i + 1:j + 1]])
        expr_text = expr.replace(b'\\', b' ').decode('utf-8', errors='replace')
        if kind in ('if', 'ifdef', 'ifndef'):
            take = _pp_condition(kind, expr_text, is_cpp) is not False
            stack.append([active, take])
            active = active and take
        elif kind in ('elif', 'elifdef', 'elifndef'):
            if stack:
                parent, taken = stack[-1]
                take = not taken and _pp_condition(kind, expr_text, is_cpp) is not False
                stack[-1][1] = taken or take
                active = parent and take
        elif kind == 'else':
            if stack:
                parent, taken = stack[-1]
                stack[-1][1] = True
                active = parent and not taken
        else:   # endif
            if stack:
                active = stack.pop()[0]
        out.extend(_spaces(l) for l in lines[i:j + 1])
        i = j + 1
    return b'\n'.join(out)


def _spaces(line: bytes) -> bytes:
    return b' ' * len(line.rstrip(b'\r')) + (b'\r' if line.endswith(b'\r') else b'')


def _error_bytes(root: Node) -> int:
    """Bytes covered by ERROR nodes (outermost only), plus missing nodes."""
    total = 0
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == 'ERROR':
            total += max(1, node.end_byte - node.start_byte)
            continue
        if node.is_missing:
            total += 1
        if node.has_error:
            stack.extend(node.children)
    return total


def estimate_tokens(text: str) -> int:
    """
    Rough token count. Real tokenization is ~1 token per 4 chars for code
    in Gemma/Llama-style tokenizers. Good enough for budget planning.

    Why not use the actual tokenizer:
    - Adds a dependency
    - Slow (we'd call it for every function)
    - We only need order-of-magnitude estimates for batching
    """
    return max(1, len(text) // 4)


def _node_text(node: Node, source: bytes) -> str:
    """Decode a node's source text from the original bytes."""
    return source[node.start_byte:node.end_byte].decode('utf-8', errors='replace')


# ─── Main extraction loop ────────────────────────────────────

def _parse_single_file(
    full_path: str,
    language: str,
) -> tuple[str, list[dict]]:
    """
    Parse a single file and return extracted function data.

    This is the CPU-bound work that can run in a worker process.
    No DB access here — just file I/O and tree-sitter parsing.

    Returns (imports_str, list_of_function_dicts).
    Each function dict has: name, class_name, params, start_line,
    end_line, body, token_count, call_sites (as JSON string).
    """
    parser = get_parser_for(language)
    if parser is None:
        return ('', [])

    func_types = FUNC_NODES.get(language, [])
    if not func_types:
        return ('', [])

    try:
        with open(full_path, 'rb') as f:
            source = f.read()
    except OSError:
        return ('', [])

    tree = parser.parse(source)
    if tree is None:
        return ('', [])

    root = tree.root_node
    imports = extract_imports(root, source, language)
    func_types_set = set(func_types)

    def collect(tree_root: Node, skip_damaged: bool) -> list[Node]:
        found = []
        for node in _iter_nodes(tree_root):
            if node.type in func_types_set and not (skip_damaged and node.has_error):
                found.append(node)
        return found

    nodes = collect(root, skip_damaged=False)
    if root.has_error and language in ('c', 'cpp'):
        blanked = parser.parse(blank_inactive_branches(source, language == 'cpp'))
        if blanked is not None and _error_bytes(blanked.root_node) < _error_bytes(root):
            # The cleaner parse, plus any intact definition of the first
            # parse it does not cover (e.g. one in an #else branch).
            kept = collect(blanked.root_node, skip_damaged=False)
            spans = [(n.start_byte, n.end_byte) for n in kept]
            for node in collect(root, skip_damaged=True):
                if not any(node.start_byte < e and s < node.end_byte for s, e in spans):
                    kept.append(node)
            nodes = sorted(kept, key=lambda n: n.start_byte)

    functions: list[dict] = []
    for node in nodes:
        # Offsets are shared by both parses, so text always comes from
        # the original bytes.
        body_text = _node_text(node, source)
        functions.append({
            'name': extract_function_name(node, source, language),
            'class_name': find_enclosing_class(node, source, language),
            'params': extract_parameters(node, source, language),
            'start_line': node.start_point[0] + 1,
            'end_line': node.end_point[0] + 1,
            'body': body_text,
            'token_count': estimate_tokens(body_text),
            'call_sites': json.dumps(extract_call_sites(node, source)),
        })
    return (imports, functions)


def extract_functions_from_file(
    full_path: str,
    file_id: int,
    language: str,
    db: sqlite3.Connection,
) -> int:
    """
    Parse a single file and insert all extracted functions.
    Returns count of functions extracted.

    This is the single-threaded convenience wrapper used when parallelism
    is disabled or for testing.
    """
    imports, functions = _parse_single_file(full_path, language)

    if imports:
        db.execute(
            'UPDATE files SET imports = ? WHERE id = ?',
            (imports, file_id)
        )

    if not functions:
        return 0

    cursor = db.cursor()
    cursor.executemany(
        """
        INSERT INTO functions
            (file_id, name, class_name, params, start_line, end_line,
             body, token_count, call_sites, scan_status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')
        """,
        [
            (file_id, f['name'], f['class_name'], f['params'],
             f['start_line'], f['end_line'], f['body'],
             f['token_count'], f['call_sites'])
            for f in functions
        ]
    )

    return len(functions)


def run_extraction(
    repo_root: str,
    db: sqlite3.Connection,
    parallel: int = 0,
) -> dict:
    """
    Pass 2: Extract all functions from all eligible source files.

    Args:
        repo_root: absolute path to the codebase
        db: open SQLite connection
        parallel: number of worker processes. 0 = auto (cpu_count),
                  1 = sequential (no multiprocessing overhead).

    Eligible = not generated, not test (per filtering config in Pass 0).
    """
    import logging
    logger = logging.getLogger(__name__)

    cursor = db.cursor()
    cursor.execute(
        """
        SELECT id, path, language FROM files
        WHERE is_generated = 0
        AND scan_status = 'pending'
        """
    )
    files = cursor.fetchall()

    if not files:
        return {'files_parsed': 0, 'parse_errors': 0, 'functions_extracted': 0}

    total_funcs = 0
    parse_errors = 0
    n_workers = parallel if parallel > 0 else (os.cpu_count() or 4)

    if n_workers > 1 and len(files) > 20:
        # ── Parallel path ─────────────────────────────────────
        # Ship (full_path, language) tuples to workers via a process pool.
        # Each worker creates its own tree-sitter parser (not picklable).
        # Workers return (imports, [func_dicts]); main process writes DB.
        from concurrent.futures import ProcessPoolExecutor, as_completed

        # Build work items: (full_path, language, file_id)
        work = [
            (os.path.join(repo_root, rel_path), language, file_id)
            for file_id, rel_path, language in files
        ]

        logger.info(
            f"Pass 2: parsing {len(work)} files across {n_workers} workers"
        )

        # Submit all work. ProcessPoolExecutor serializes args via pickle;
        # strings are fine. We map futures back to file_id for DB writes.
        results: dict[int, tuple] = {}  # file_id -> (imports, funcs) or error

        with ProcessPoolExecutor(max_workers=n_workers) as pool:
            future_to_fid = {}
            for full_path, language, file_id in work:
                fut = pool.submit(_parse_single_file, full_path, language)
                future_to_fid[fut] = file_id

            for fut in as_completed(future_to_fid):
                file_id = future_to_fid[fut]
                try:
                    results[file_id] = fut.result()
                except Exception as e:
                    results[file_id] = e

        # Write results to DB (single-threaded, SQLite is not thread-safe)
        for file_id, rel_path, language in files:
            result = results.get(file_id)
            if result is None or isinstance(result, Exception):
                parse_errors += 1
                err_msg = str(result)[:500] if result else 'no result'
                db.execute(
                    "UPDATE files SET scan_status = 'error_parse', "
                    "error_message = ? WHERE id = ?",
                    (err_msg, file_id)
                )
                continue

            imports, functions = result
            if imports:
                db.execute(
                    'UPDATE files SET imports = ? WHERE id = ?',
                    (imports, file_id)
                )

            if functions:
                cursor.executemany(
                    """
                    INSERT INTO functions
                        (file_id, name, class_name, params, start_line,
                         end_line, body, token_count, call_sites, scan_status)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')
                    """,
                    [
                        (file_id, f['name'], f['class_name'], f['params'],
                         f['start_line'], f['end_line'], f['body'],
                         f['token_count'], f['call_sites'])
                        for f in functions
                    ]
                )
                total_funcs += len(functions)

            db.execute(
                "UPDATE files SET scan_status = 'parsed' WHERE id = ?",
                (file_id,)
            )

    else:
        # ── Sequential path ───────────────────────────────────
        # For small file sets or when parallel=1, avoid process pool overhead.
        for file_id, rel_path, language in files:
            full_path = os.path.join(repo_root, rel_path)
            try:
                count = extract_functions_from_file(
                    full_path, file_id, language, db
                )
                total_funcs += count
                db.execute(
                    "UPDATE files SET scan_status = 'parsed' WHERE id = ?",
                    (file_id,)
                )
            except Exception as e:
                parse_errors += 1
                db.execute(
                    "UPDATE files SET scan_status = 'error_parse', "
                    "error_message = ? WHERE id = ?",
                    (str(e)[:500], file_id)
                )

    db.commit()

    return {
        'files_parsed': len(files) - parse_errors,
        'parse_errors': parse_errors,
        'functions_extracted': total_funcs,
    }


# TODO: Better return-type extraction. Currently we only get parameters.
# Return types help the LLM understand what a function produces.

# TODO: Extract function-level decorators/annotations (Python @decorator,
# Java @Override, C __attribute__) - these often carry security-relevant
# information (e.g. @PreAuthorize in Spring, __attribute__((deprecated))).

# TODO: Handle the special case of kernel-style C macros that wrap
# functions (DEFINE_PER_CPU, SYSCALL_DEFINEN, etc.). These appear as
# macro_invocation nodes, not function_definition, but they DEFINE
# functions semantically.
