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
import json
import os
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
    'cpp': ['function_definition', 'template_declaration'],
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

def extract_function_name(node: Node, source: bytes, lang: str) -> str:
    """
    Extract the function name from a function definition node.
    The exact path through the AST depends on the language grammar.
    """
    if lang in ('c', 'cpp'):
        # C/C++: function_definition → declarator → function_declarator → identifier
        # The declarator may be wrapped in pointer_declarator, parenthesized_declarator
        declarator = node.child_by_field_name('declarator')
        while declarator and declarator.type in (
            'pointer_declarator', 'parenthesized_declarator',
            'reference_declarator'
        ):
            inner = declarator.child_by_field_name('declarator')
            if not inner:
                break
            declarator = inner

        if declarator and declarator.type == 'function_declarator':
            name_node = declarator.child_by_field_name('declarator')
            if name_node:
                return _node_text(name_node, source)

    elif lang in ('java', 'python', 'javascript', 'typescript', 'go', 'rust'):
        name_node = node.child_by_field_name('name')
        if name_node:
            return _node_text(name_node, source)

    return '<anonymous>'


def extract_parameters(node: Node, source: bytes, lang: str) -> str:
    """Extract parameter list as raw text. Used for signatures in prompts."""
    if lang in ('c', 'cpp'):
        declarator = node.child_by_field_name('declarator')
        # Drill through pointer/reference wrappers
        while declarator and declarator.type in (
            'pointer_declarator', 'parenthesized_declarator',
            'reference_declarator'
        ):
            inner = declarator.child_by_field_name('declarator')
            if not inner:
                break
            declarator = inner

        if declarator and declarator.type == 'function_declarator':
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


def extract_imports(root: Node, source: bytes, lang: str) -> str:
    """Extract all import/include statements from the file."""
    import_types = set(IMPORT_NODES.get(lang, []))
    if not import_types:
        return ''

    imports: list[str] = []

    def walk(node: Node):
        if node.type in import_types:
            text = _node_text(node, source).strip()
            if text:
                imports.append(text)
        for child in node.children:
            walk(child)

    walk(root)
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

    def walk(n: Node):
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
        for child in n.children:
            walk(child)

    walk(node)

    # Deduplicate while preserving order (some functions call same callee
    # multiple times - we only need to record the relationship once)
    seen = set()
    unique = []
    for c in calls:
        if c not in seen:
            seen.add(c)
            unique.append(c)
    return unique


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
    functions: list[dict] = []

    def walk(node: Node):
        if node.type in func_types_set:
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
        for child in node.children:
            walk(child)

    walk(root)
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
