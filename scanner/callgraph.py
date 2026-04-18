"""
callgraph.py - Pass 3: Call graph construction, risk scoring, function grouping.

WHAT THIS DOES:
    Three things that together prepare the analysis ordering:

    1. CALL GRAPH: Build a directed graph of who-calls-whom from the
       call_sites we extracted in Pass 2. Insert edges into call_edges.

    2. RISK SCORING: Score every function 0-100 based on security-relevant
       indicators (handles input, calls dangerous APIs, has SAST findings,
       etc.). Update functions.risk_score.

    3. FUNCTION GROUPING: Identify sets of functions that must be analyzed
       TOGETHER (taint paths from input source to dangerous sink, mutual
       recursion cycles, etc.). Insert into function_groups.

WHY THIS PASS IS CRITICAL:
    Without it we'd analyze functions in arbitrary order. With it:
    - Highest-risk functions get analyzed FIRST (so early stops still
      yield value)
    - Cross-function vulnerabilities (taint flow, TOCTOU, auth bypass)
      that single-function analysis misses get caught in Pass 5
    - SAST findings get cross-referenced with call relationships

CALL GRAPH RESOLUTION:
    The hard problem: function `foo()` named in a call_site might be
    defined in any of N files. We use this priority:
    1. Same-file definition (confidence 1.0)
    2. Same-directory/module (confidence 0.7)
    3. First match anywhere (confidence 0.3)

    For C codebases we ideally augment this with cflow output (Pass 1).
"""

from __future__ import annotations
import json
import re
import sqlite3
from collections import defaultdict
from typing import Optional

import networkx as nx

from scanner.config import RiskScoringConfig


# ─── Heuristic patterns for risk scoring ─────────────────────
#
# These regex patterns identify security-relevant code features.
# Per-language because the syntax differs (e.g. Python's `eval` vs
# C's `system`).

DANGEROUS_APIS: dict[str, list[str]] = {
    'c': [
        # Buffer overflows (classic)
        r'\bstrcpy\b', r'\bstrcat\b', r'\bsprintf\b', r'\bgets\b',
        r'\bscanf\b', r'\bvsprintf\b', r'\bvscanf\b', r'\bfscanf\b',
        r'\bsscanf\b', r'\bstrncpy\b',  # strncpy doesn't null-terminate!
        # Command/code injection
        r'\bsystem\b', r'\bpopen\b', r'\bexecve?\b', r'\bexecl[pe]?\b',
        r'\bfork\b', r'\bdlopen\b', r'\bdlsym\b',
        # Format strings
        r'\bprintf\b', r'\bfprintf\b', r'\bsyslog\b', r'\bsnprintf\b',
        r'\bvprintf\b', r'\bvfprintf\b', r'\bvsnprintf\b',
        # Memory management
        r'\bmalloc\b', r'\bcalloc\b', r'\brealloc\b', r'\balloca\b',
        r'\bfree\b', r'\bmemcpy\b', r'\bmemmove\b', r'\bmemset\b',
        r'\bmemcmp\b',  # non-constant-time comparison
        # Weak/broken crypto
        r'\bDES_', r'\bMD5_', r'\bSHA1_', r'\bRC4', r'\bBF_',
        r'\brand\b', r'\bsrand\b', r'\brandom\b', r'\bsrandom\b',
        r'\bdrand48\b',
        # File races / unsafe file ops
        r'\bmktemp\b', r'\btmpnam\b', r'\baccess\b', r'\bchmod\b',
        r'\bchown\b', r'\bunlink\b', r'\brename\b', r'\blink\b',
        r'\bsymlink\b', r'\bstat\b',
        # Signal handling
        r'\bsignal\b', r'\blongjmp\b', r'\bsetjmp\b',
        # Type confusion / dangerous casts
        r'\batoi\b', r'\batol\b', r'\batof\b',  # no error checking
        r'\bstrtol\b',  # only dangerous if errno not checked
        # Network
        r'\bsocket\b', r'\bbind\b', r'\blisten\b', r'\bconnect\b',
        r'\baccept\b', r'\bsend\b', r'\brecv\b', r'\bsendto\b',
        r'\brecvfrom\b', r'\bselect\b', r'\bpoll\b',
        # Kernel-specific (OpenBSD/Linux)
        r'\bcopyin\b', r'\bcopyout\b', r'\bm_copydata\b',
        r'\bm_pullup\b', r'\bm_pulldown\b',
        r'\bsetuid\b', r'\bseteuid\b', r'\bsetgid\b', r'\bsetegid\b',
        # Integer-dangerous
        r'\bntohl?\b', r'\bntohs\b', r'\bhtonl?\b', r'\bhtons\b',
        # OpenSSL
        r'\bEVP_', r'\bRSA_', r'\bDH_', r'\bEC_', r'\bBN_',
        r'\bSSL_read\b', r'\bSSL_write\b',
    ],
    'cpp': [
        # All C patterns apply to C++ plus:
        # Buffer overflows
        r'\bstrcpy\b', r'\bstrcat\b', r'\bsprintf\b', r'\bgets\b',
        r'\bscanf\b', r'\bvsprintf\b', r'\bsscanf\b', r'\bstrncpy\b',
        # Command injection
        r'\bsystem\b', r'\bpopen\b', r'\bexecve?\b',
        # Memory
        r'\bmalloc\b', r'\bfree\b', r'\brealloc\b', r'\balloca\b',
        r'\bmemcpy\b', r'\bmemmove\b', r'\bmemset\b', r'\bmemcmp\b',
        # C++ casts (dangerous ones)
        r'reinterpret_cast', r'const_cast',
        r'\bstatic_cast\b',  # can still be dangerous
        # C++ smart pointer misuse signals
        r'\.get\(\)', r'\.release\(\)',  # raw ptr escaping ownership
        r'new\s+\w', r'\bdelete\b',  # manual memory (should be smart ptr)
        # Concurrency
        r'\bmutex\b', r'\block_guard\b', r'\bunique_lock\b',
        r'std::thread', r'std::async', r'pthread_',
        r'std::atomic', r'memory_order_relaxed',
        # Crypto (OpenSSL, Boost, i2pd-specific)
        r'\bEVP_', r'\bRSA_', r'\bDH_', r'\bEC_KEY',
        r'\bAES_', r'\bSHA256_', r'\bSHA512_',
        r'RAND_bytes', r'RAND_pseudo_bytes',
        # Network
        r'\bsocket\b', r'\baccept\b', r'\brecv\b', r'\bsend\b',
        r'\bconnect\b', r'\bbind\b', r'\blisten\b',
        r'boost::asio', r'async_read', r'async_write',
        # Type dangerous
        r'\batoi\b', r'\batol\b', r'\batof\b',
        r'\bntohl?\b', r'\bntohs\b',
        # Weak crypto
        r'\bDES_', r'\bMD5_', r'\bSHA1_', r'\bRC4', r'\bBF_',
        r'\brand\b', r'\bsrand\b', r'\brandom\b',
        # Signal / setuid
        r'\bsignal\b', r'\bsetuid\b', r'\bseteuid\b',
        # File ops
        r'\bmktemp\b', r'\btmpnam\b', r'\baccess\b',
    ],
    'java': [
        r'executeQuery', r'executeUpdate', r'createQuery',
        r'createNativeQuery', r'createSQLQuery',
        r'Runtime\.getRuntime\(\)\.exec',
        r'ProcessBuilder',
        r'readObject', r'readUnshared', r'ObjectInputStream',
        r'XMLInputFactory', r'DocumentBuilderFactory',
        r'SAXParser', r'TransformerFactory',
        r'\bDES\b', r'\bMD5\b', r'\bSHA1\b',
        r'Cipher\.getInstance', r'MessageDigest\.getInstance',
        r'SecureRandom', r'KeyGenerator',
        r'\.getClass\(\)\.forName', r'Class\.forName',
        r'Method\.invoke', r'reflect\.',
        r'HttpURLConnection', r'URL\(',
        r'FileInputStream', r'FileOutputStream',
        r'PrintWriter', r'socket\b',
    ],
    'python': [
        r'\beval\(', r'\bexec\(',
        r'os\.system', r'subprocess\.call', r'subprocess\.Popen',
        r'subprocess\.run.*shell\s*=\s*True',
        r'pickle\.loads?', r'yaml\.load\(', r'yaml\.unsafe_load',
        r'\.execute\(', r'\.executemany\(',
        r'importlib\.import_module', r'__import__',
        r'ctypes\.', r'cffi\.', r'tempfile\.mktemp',
        r'hashlib\.md5', r'hashlib\.sha1',
        r'random\.random', r'random\.randint',  # not CSPRNG
    ],
    'javascript': [
        r'\beval\(', r'Function\s*\(',
        r'innerHTML\s*=', r'document\.write', r'outerHTML\s*=',
        r'child_process', r'\.exec\(', r'\.execSync\(',
        r'\.createReadStream', r'\.createWriteStream',
        r'crypto\.createCipher\b',  # deprecated, use createCipheriv
        r'Math\.random',  # not CSPRNG
        r'JSON\.parse',   # can throw, DoS potential
    ],
    'go': [
        r'exec\.Command', r'os/exec',
        r'unsafe\.Pointer', r'reflect\.',
        r'fmt\.Sprintf.*%s.*sql',
        r'crypto/md5', r'crypto/sha1', r'crypto/des',
        r'math/rand\b',  # not crypto/rand
        r'net\.Listen', r'net\.Dial',
    ],
    'rust': [
        r'unsafe\s*\{', r'transmute',
        r'std::process::Command',
        r'from_raw_parts', r'as_mut_ptr',
        r'forget\b',  # mem::forget can leak
    ],
}

INPUT_PATTERNS: dict[str, list[str]] = {
    'c': [
        r'\brecv\b', r'\bread\b', r'\bfgets\b', r'\bgetenv\b',
        r'\bargv\b', r'\bstdin\b', r'\baccept\b', r'\brecvfrom\b',
        r'\brecvmsg\b', r'\bgetline\b', r'\bsysctl\b',
        r'\bfread\b', r'\bgetchar\b', r'\bgetc\b',
        r'\bcopyin\b',  # kernel: copy from userspace
        r'\bfuword\b', r'\bfubyte\b',  # kernel: fetch from user
        r'\bm_pullup\b',  # kernel: network mbuf data access
        r'\bsorecv\b', r'\bsoreceive\b',  # kernel: socket receive
    ],
    'cpp': [
        r'\bcin\s*>>', r'\bgetline\(',
        r'std::cin', r'\brecv\b', r'\baccept\b',
        r'\bread\b', r'\bfgets\b', r'\bgetenv\b', r'\bargv\b',
        r'\brecvfrom\b', r'\brecvmsg\b',
        # Boost.Asio (i2pd uses this extensively)
        r'async_read', r'async_receive', r'read_some',
        r'async_read_some', r'receive\b',
        # i2pd-specific input patterns
        r'HandleReceivedPacket', r'HandlePayload',
        r'ProcessMessage', r'HandleI2NP',
        r'HandleData', r'ProcessData',
    ],
    'java': [
        r'getParameter', r'getHeader', r'getInputStream',
        r'getReader', r'@RequestMapping', r'@PostMapping',
        r'@GetMapping', r'@RequestBody', r'@RequestParam',
        r'getRemoteAddr', r'BufferedReader',
        r'Socket\.getInputStream', r'DataInputStream',
        r'readLine\b', r'readFully\b', r'readUTF\b',
    ],
    'python': [
        r'request\.(form|args|data|json|files|values)',
        r'\binput\(', r'sys\.argv', r'os\.environ',
        r'flask\.request', r'fastapi\.', r'django\..*request',
        r'\.recv\(', r'\.recvfrom\(', r'\.readline\(',
    ],
    'javascript': [
        r'req\.(body|query|params|headers)',
        r'process\.argv', r'process\.env',
        r'document\.location', r'document\.URL',
        r'window\.location\.search',
        r'\.on\([\'"]data[\'"]', r'\.on\([\'"]message[\'"]',
    ],
    'go': [
        r'http\.Request', r'r\.Form', r'r\.URL\.Query',
        r'os\.Args', r'os\.Getenv',
        r'bufio\.NewReader', r'io\.ReadAll',
        r'net\.Conn',
    ],
    'rust': [
        r'std::env::args', r'std::env::var',
        r'TcpStream', r'TcpListener',
        r'BufReader', r'\.read\(',
    ],
}

# Concurrency-related patterns (used for risk scoring boost)
CONCURRENCY_PATTERNS = [
    r'\bmutex\b', r'\bpthread_mutex', r'\block\b', r'\bunlock\b',
    r'\brwlock\b', r'\bspinlock\b', r'\bspin_lock\b',
    r'std::mutex', r'std::thread', r'std::atomic',
    r'std::condition_variable', r'std::future',
    r'lock_guard', r'unique_lock', r'shared_lock',
    r'pthread_create', r'pthread_join',
    r'\bvolatile\b',
    r'boost::thread', r'boost::mutex',
    r'std::async', r'thread_local',
]

NETWORK_PATTERNS = [
    r'\bsocket\b', r'\bconnect\b', r'\bbind\b', r'\blisten\b',
    r'\bsend\b', r'\brecv\b', r'\bhttp', r'\bhttps',
    r'\bsql\b', r'\bquery\b', r'\bfetch\b', r'\brequest\b',
]

AUTH_CRYPTO_PATTERNS = [
    r'\bauth', r'\blogin', r'\bpassword', r'\btoken',
    r'\bsession', r'\bencrypt', r'\bdecrypt', r'\bsign\b',
    r'\bverify', r'\bhash', r'\bkey\b', r'\bcert',
    r'\bhmac', r'\baes\b', r'\brsa\b', r'\becdsa\b',
]


def _matches_any(text: str, patterns: list[str]) -> bool:
    """True if any of the patterns matches the text (case-insensitive)."""
    for p in patterns:
        if re.search(p, text, re.IGNORECASE):
            return True
    return False


# ─── Call graph construction ─────────────────────────────────

def build_call_graph(db: sqlite3.Connection) -> nx.DiGraph:
    """
    Build a NetworkX directed graph from the functions table's call_sites.

    Nodes = function IDs (with metadata: name, file_id, language, etc.)
    Edges = caller -> callee (with metadata: confidence, source)

    Resolution strategy:
    1. Build a name->[func_ids] index across all functions
    2. For each function's call_sites, look up candidates by name
    3. Prefer same-file matches > same-directory > anywhere
    4. Insert resolved edges into both NetworkX graph AND call_edges table

    Returns the graph (kept in memory for Pass 3 grouping logic).
    """
    G = nx.DiGraph()
    cursor = db.cursor()

    # Load all functions with their containing file metadata
    cursor.execute(
        """
        SELECT f.id, f.name, f.class_name, f.call_sites,
               f.file_id, fi.path, fi.language
        FROM functions f
        JOIN files fi ON f.file_id = fi.id
        WHERE fi.is_generated = 0
        """
    )
    functions = cursor.fetchall()

    # Build resolution index: (name, language) -> list of (func_id, file_id, dir)
    name_index: dict[tuple[str, str], list[tuple]] = defaultdict(list)

    for func_id, name, class_name, _, file_id, path, lang in functions:
        # Add the function as a node
        directory = '/'.join(path.split('/')[:-1])
        G.add_node(
            func_id,
            name=name, class_name=class_name,
            file_id=file_id, path=path, directory=directory,
            language=lang
        )

        # Index by bare name and (if applicable) qualified name
        name_index[(name, lang)].append((func_id, file_id, directory))
        if class_name:
            name_index[(f"{class_name}::{name}", lang)].append(
                (func_id, file_id, directory)
            )
            name_index[(f"{class_name}.{name}", lang)].append(
                (func_id, file_id, directory)
            )

    # Now build edges from each function's call_sites
    edges_to_insert: list[tuple] = []

    for func_id, _, _, call_sites_json, caller_file_id, caller_path, lang in functions:
        try:
            call_sites = json.loads(call_sites_json or '[]')
        except json.JSONDecodeError:
            continue

        caller_dir = '/'.join(caller_path.split('/')[:-1])

        for callee_name in call_sites:
            candidates = name_index.get((callee_name, lang), [])
            if not candidates:
                continue

            # Pick the best candidate
            best, confidence = _pick_best_callee(
                candidates, caller_file_id, caller_dir
            )

            if best is not None and best != func_id:  # No self-edges
                G.add_edge(func_id, best, confidence=confidence)
                edges_to_insert.append((
                    func_id, best, 'direct', confidence, 'tree-sitter'
                ))

    # Bulk insert edges
    cursor.executemany(
        """
        INSERT OR IGNORE INTO call_edges
            (caller_id, callee_id, call_type, confidence, source)
        VALUES (?, ?, ?, ?, ?)
        """,
        edges_to_insert
    )
    db.commit()

    return G


def _pick_best_callee(
    candidates: list[tuple],
    caller_file_id: int,
    caller_dir: str
) -> tuple[Optional[int], float]:
    """
    Pick the most likely callee from candidates.
    Returns (function_id, confidence) or (None, 0.0) if no good match.
    """
    # Strongest: same file
    same_file = [c for c in candidates if c[1] == caller_file_id]
    if same_file:
        return (same_file[0][0], 1.0)

    # Medium: same directory (likely same module)
    same_dir = [c for c in candidates if c[2] == caller_dir]
    if same_dir:
        return (same_dir[0][0], 0.7)

    # Weak: just take the first match
    if candidates:
        return (candidates[0][0], 0.3)

    return (None, 0.0)


# ─── Risk scoring ────────────────────────────────────────────

def compute_risk_scores(
    db: sqlite3.Connection,
    G: nx.DiGraph,
    config: RiskScoringConfig,
) -> dict[int, float]:
    """
    Score every function 0-100. Higher score = analyze first.

    The scoring is a weighted sum of independent indicators (see docstring
    in module-level config). It's intentionally simple and tunable - real
    quality comes from the LLM analysis, not the scoring.
    """
    cursor = db.cursor()
    scores: dict[int, float] = {}

    for func_id in G.nodes():
        node_data = G.nodes[func_id]
        lang = node_data.get('language', 'c')
        score = 0.0

        # Fetch the function body
        row = cursor.execute(
            'SELECT body FROM functions WHERE id = ?', (func_id,)
        ).fetchone()
        if not row:
            continue
        body = row[0]

        # Factor: handles untrusted input
        if _matches_any(body, INPUT_PATTERNS.get(lang, [])):
            score += config.handles_user_input

        # Factor: contains dangerous APIs
        if _matches_any(body, DANGEROUS_APIS.get(lang, [])):
            score += config.dangerous_apis

        # Factor: network/database I/O
        if _matches_any(body, NETWORK_PATTERNS):
            score += config.network_io

        # Factor: auth/crypto operations
        if _matches_any(body, AUTH_CRYPTO_PATTERNS):
            score += config.auth_crypto

        # Factor: high in-degree (called by many)
        in_deg = G.in_degree(func_id)
        if in_deg >= 10:
            score += config.high_in_degree
        elif in_deg >= 5:
            score += config.high_in_degree // 2

        # Factor: existing SAST findings
        sast_count = cursor.execute(
            """
            SELECT COUNT(*) FROM sast_findings sf
            JOIN functions f ON sf.file_id = f.file_id
            WHERE f.id = ?
            AND sf.line_start >= f.start_line
            AND sf.line_start <= f.end_line
            """,
            (func_id,)
        ).fetchone()[0]
        if sast_count > 0:
            score += min(config.has_sast_findings, sast_count * 3)

        # Factor: large/complex function
        token_row = cursor.execute(
            'SELECT token_count FROM functions WHERE id = ?', (func_id,)
        ).fetchone()
        if token_row and token_row[0] > 500:
            score += config.large_function

        # Factor: concurrency primitives (locks, threads, atomics)
        # Functions touching concurrency are much more likely to have
        # subtle bugs (races, deadlocks, ordering violations)
        if _matches_any(body, CONCURRENCY_PATTERNS):
            score += 10

        scores[func_id] = min(score, 100)

    # Bulk update DB
    cursor.executemany(
        'UPDATE functions SET risk_score = ? WHERE id = ?',
        [(score, fid) for fid, score in scores.items()]
    )
    db.commit()

    return scores


# ─── Function grouping ───────────────────────────────────────

def form_function_groups(
    G: nx.DiGraph,
    db: sqlite3.Connection,
    max_group_tokens: int = 14000,
) -> dict:
    """
    Identify groups of functions that must be analyzed together.

    Returns stats dict with group counts by type.

    Strategies:
    1. TAINT PATHS: source (input handler) -> ... -> sink (dangerous API)
       Limited to depth 5 to avoid combinatorial explosion.
    2. STRONGLY CONNECTED COMPONENTS: mutually-recursive function sets.
       These must be analyzed together because their behavior depends
       on each other.
    3. (TODO) SHARED STATE: functions writing to same global/static.
    4. (TODO) AUTH CHAINS: functions in path from auth check to
       protected operation.
    """
    cursor = db.cursor()
    stats = {'taint_path': 0, 'mutual_recursion': 0}

    # Cache token counts to avoid repeated DB queries
    token_counts: dict[int, int] = {}
    for row in cursor.execute(
        'SELECT id, token_count FROM functions'
    ).fetchall():
        token_counts[row[0]] = row[1]

    # Identify input sources and dangerous sinks (already partially done
    # in risk scoring, but we need the actual sets for path-finding)
    sources: set[int] = set()
    sinks: set[int] = set()

    for func_id in G.nodes():
        lang = G.nodes[func_id].get('language', 'c')
        body_row = cursor.execute(
            'SELECT body FROM functions WHERE id = ?', (func_id,)
        ).fetchone()
        if not body_row:
            continue
        body = body_row[0]

        if _matches_any(body, INPUT_PATTERNS.get(lang, [])):
            sources.add(func_id)
        if _matches_any(body, DANGEROUS_APIS.get(lang, [])):
            sinks.add(func_id)

    grouped_funcs: set[int] = set()

    # Strategy 1: Taint paths
    # For performance, cap the search to high-confidence edges only
    G_high_conf = nx.DiGraph()
    for u, v, data in G.edges(data=True):
        if data.get('confidence', 0) >= 0.7:
            G_high_conf.add_edge(u, v)

    for source in sources:
        if source not in G_high_conf:
            continue

        # Find all sinks reachable from this source within depth 5
        try:
            descendants = nx.descendants_at_distance(G_high_conf, source, 1) | \
                         nx.descendants_at_distance(G_high_conf, source, 2) | \
                         nx.descendants_at_distance(G_high_conf, source, 3) | \
                         nx.descendants_at_distance(G_high_conf, source, 4) | \
                         nx.descendants_at_distance(G_high_conf, source, 5)
        except nx.NetworkXError:
            continue

        reachable_sinks = sinks & descendants
        if not reachable_sinks:
            continue

        for sink in reachable_sinks:
            try:
                # Use the shortest path to avoid combinatorial explosion
                path = nx.shortest_path(G_high_conf, source, sink)
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                continue

            if len(path) < 2:
                continue

            # Check token budget
            total_tokens = sum(token_counts.get(fid, 0) for fid in path)
            if total_tokens > max_group_tokens:
                continue

            cursor.execute(
                """
                INSERT INTO function_groups
                    (group_type, function_ids, total_tokens, metadata,
                     scan_status)
                VALUES ('taint_path', ?, ?, ?, 'pending')
                """,
                (
                    json.dumps(path),
                    total_tokens,
                    json.dumps({'source_id': source, 'sink_id': sink}),
                )
            )
            grouped_funcs.update(path)
            stats['taint_path'] += 1

    # Strategy 2: Strongly connected components (mutual recursion)
    for scc in nx.strongly_connected_components(G):
        if len(scc) <= 1:
            continue  # Single nodes aren't "groups"

        scc_list = list(scc)
        total_tokens = sum(token_counts.get(fid, 0) for fid in scc_list)

        if total_tokens > max_group_tokens:
            continue  # Too large to analyze together

        cursor.execute(
            """
            INSERT INTO function_groups
                (group_type, function_ids, total_tokens, scan_status)
            VALUES ('mutual_recursion', ?, ?, 'pending')
            """,
            (json.dumps(scc_list), total_tokens)
        )
        grouped_funcs.update(scc_list)
        stats['mutual_recursion'] += 1

    db.commit()
    stats['total_grouped_functions'] = len(grouped_funcs)
    return stats


# ─── Helpers used by analyzer.py ─────────────────────────────

def get_neighbor_signatures(
    db: sqlite3.Connection,
    G: nx.DiGraph,
    func_id: int,
    direction: str,
    limit: int = 5
) -> list[dict]:
    """
    Get caller or callee functions of `func_id` for context injection.

    direction: 'callers' or 'callees'

    Returns list of dicts with name, signature, body_excerpt.
    """
    if direction == 'callers':
        neighbors = list(G.predecessors(func_id))[:limit]
    else:
        neighbors = list(G.successors(func_id))[:limit]

    if not neighbors:
        return []

    cursor = db.cursor()
    placeholders = ','.join('?' * len(neighbors))
    rows = cursor.execute(
        f"""
        SELECT id, name, params, body
        FROM functions WHERE id IN ({placeholders})
        """,
        neighbors
    ).fetchall()

    result = []
    for row in rows:
        # Take just the first ~5 lines as context excerpt
        excerpt = '\n'.join(row[3].split('\n')[:5])
        result.append({
            'id': row[0],
            'name': row[1],
            'params': row[2] or '()',
            'excerpt': excerpt,
        })
    return result


def find_transitive_callers(
    G: nx.DiGraph,
    func_id: int,
    max_depth: int = 3
) -> set[int]:
    """
    Find all functions that transitively call `func_id` up to max_depth.
    Used for incremental scan invalidation.
    """
    affected: set[int] = set()
    if func_id not in G:
        return affected

    frontier = {func_id}
    for _ in range(max_depth):
        new_callers: set[int] = set()
        for fid in frontier:
            new_callers.update(G.predecessors(fid))
        new_callers -= affected
        if not new_callers:
            break
        affected.update(new_callers)
        frontier = new_callers

    return affected
