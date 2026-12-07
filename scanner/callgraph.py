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

    For C, edges resolved by cflow (run at the end of Pass 2) are added
    at full confidence.
"""

from __future__ import annotations
import functools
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
        r'\brecv\b', r'\bread\b', r'\bfgets\b',
        r'\baccept\b', r'\brecvfrom\b',
        r'\brecvmsg\b', r'\bgetline\b', r'\bsysctl\b',
        r'\bfread\b', r'\bgetc\b',
        r'\bcopyin\b',  # kernel: copy from userspace
        r'\bfuword\b', r'\bfubyte\b',  # kernel: fetch from user
        r'\bm_pullup\b',  # kernel: network mbuf data access
        r'\bsorecv\b', r'\bsoreceive\b',  # kernel: socket receive
    ],
    'cpp': [
        r'\bgetline\(',
        r'\brecv\b', r'\baccept\b',
        r'\bread\b', r'\bfgets\b',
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

# Reading fields out of wire data: most protocol and file-format code
# never calls recv() itself, it takes bytes from a buffer that someone
# else filled (OpenSSH's sshbuf_get_u32/sshpkt_get_string, i2pd's
# bufbe16toh, ntohl after a memcpy, GET_32BIT, PEEK_U32). A function
# that does this is a parser of untrusted input wherever the bytes came
# from, and scores as an input handler. (Without these, OpenSSH's
# pre-authentication KEXINIT parser ranked 1757th of 4215 functions.)
WIRE_READ_PATTERNS = [
    r'\b\w+_get_(?:u8|u16|u32|u64|u_?int\d*|int\d+|s?char|bignum\w*|'
    r'c?string\w*|stringb|ptr|ec|u24)\b',
    r'\b(?:buf)?(?:be|le)(?:16|24|32|64)toh\b', r'\bntoh(?:s|l|ll)\b',
    r'\b(?:PEEK|GET|peek|get|read|READ|load|LOAD)_?(?:U|UINT|u|uint|BE|LE|be|le)'
    r'(?:8|16|24|32|64)\w*\b',
    r'\bGET_\d+BIT\w*\b', r'\bmtod\b', r'\bm_copydata\b',
]
INPUT_PATTERNS['c'] += WIRE_READ_PATTERNS
INPUT_PATTERNS['cpp'] += WIRE_READ_PATTERNS

# Input from the invoking user or environment: argv, environment,
# terminal. Attacker-controlled only across a privilege boundary
# (setuid programs, environment passed by a daemon), so it counts for
# less than network or file input (risk_scoring.local_input); a
# command-line tool's main() should not outrank a network parser.
LOCAL_INPUT_PATTERNS: dict[str, list[str]] = {
    'c': [r'\bargv\b', r'\bgetenv\b', r'\bstdin\b', r'\bgetchar\b'],
    'cpp': [r'\bargv\b', r'\bgetenv\b', r'\bstdin\b', r'\bgetchar\b',
            r'\bcin\s*>>', r'std::cin'],
}

# Comments and string literals are not code: "read the packet" in a
# comment or "authentication failed" in a log message must not make a
# function an input handler or crypto code. Only for C and C++, whose
# patterns here never need to see inside a string.
_C_COMMENT_OR_STRING = re.compile(
    r'//[^\n]*|/\*.*?(?:\*/|$)|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'',
    re.DOTALL)


def code_only(body: str, language: str) -> str:
    """The body with comments removed and string literals emptied
    (C and C++; other languages are returned unchanged)."""
    if language not in ('c', 'cpp') or not body:
        return body or ''
    return _C_COMMENT_OR_STRING.sub(
        lambda m: ' ' if m.group(0)[0] == '/' else m.group(0)[0] * 2, body)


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


# Functions that turn bytes into structure are where memory-safety
# bugs concentrate, and they are also the ones a fuzzer can drive.
PARSER_NAME_PATTERN = re.compile(
    r'(pars|decod|deserial|unpack|unmarshal|inflate|decompress|extract|'
    r'read_|_read|recv|handle|process|dissect|scan|lex|token|'
    r'(?<!up)(?<!down)load|import|'
    r'from_(bytes|buf|wire|string))',
    re.IGNORECASE,
)
# A (pointer, length) pair in the parameter list.
BUFFER_PARAMS_PATTERN = re.compile(
    r'(char|uint8_t|u_char|uchar|void|byte|u8|BYTE)\s*(const\s*)?\*[^,)]*,'
    r'[^,)]*\b(size_t|int|unsigned|uint\d+_t|u_int|long|ssize_t|len|DWORD)\b',
    re.IGNORECASE,
)

# Lens gating: a lens runs on a function only if the function shows a
# sign of that bug class (or the lens is configured as a core lens).
# `languages` limits a lens to languages where the class exists at all.
# `patterns: None` means "always relevant in those languages".
LENS_RELEVANCE: dict[str, dict] = {
    'memory_safety': {'languages': ('c', 'cpp'), 'patterns': None},
    'cpp_safety': {'languages': ('cpp',), 'patterns': None},
    'integer_safety': {
        'languages': ('c', 'cpp', 'go', 'rust', 'java'),
        'patterns': [
            r'\b(len|length|size|count|num|n|off|offset|idx|index|cap)\w*\s*'
            r'([-+*/%]|<<|>>)', r'[-+*]\s*(sizeof|len|size)\b',
            r'\b(malloc|calloc|realloc|alloca|new)\b', r'\(\s*(int|short|char|'
            r'uint\d+_t|int\d+_t|size_t|unsigned)\s*\)',
            r'\bntoh[sl]\b', r'\b(memcpy|memmove|memset)\b',
        ],
    },
    'crypto': {'patterns': [
        r'crypt', r'cipher', r'\b(aes|des|rsa|dsa|ecdsa|ecdh|dh|hmac|sha\d*|'
        r'md5|chacha|poly1305|ed25519|x25519|elgamal)', r'\b(iv|nonce|salt)\b',
        r'\bEVP_', r'\bBN_', r'sign(ature)?', r'verif', r'\brand', r'key',
        r'digest', r'hash',
    ]},
    'side_channel': {'patterns': [
        r'crypt', r'\b(memcmp|strcmp|strncmp|bcmp)\b', r'hmac', r'\bmac\b',
        r'signature', r'\b(secret|password|passwd|token)', r'private',
        r'padding', r'\bkey',
    ]},
    'auth_logic': {'patterns': [
        r'auth', r'login', r'passw', r'token', r'session', r'priv', r'perm',
        r'access', r'\b(uid|gid|euid|cred|role|admin|root|owner)', r'allow',
        r'deny', r'verif', r'check', r'valid', r'acl\b', r'cookie',
    ]},
    'input_validation': {'patterns': None},
    'concurrency': {'patterns': CONCURRENCY_PATTERNS + [
        r'\bsignal\b', r'sigaction', r'\batomic', r'\bstatic\b',
        r'\bglobal', r'\bfork\b',
    ]},
    'network_protocol': {'patterns': NETWORK_PATTERNS + [
        r'pars', r'packet', r'\bpkt', r'\bmsg', r'messag', r'header',
        r'payload', r'frame', r'proto', r'\bbuf', r'decod', r'\blen',
        r'ntoh', r'hton',
    ]},
    'resource_management': {'patterns': [
        r'\b(malloc|calloc|realloc|free|strdup|alloca)\b', r'\bnew\b',
        r'\bdelete\b', r'\b(open|close|fopen|fclose|socket|accept|dup2?|'
        r'pipe|mmap|munmap)\b', r'lock', r'_ptr\b', r'release', r'acquire',
        r'retain', r'\bref', r'goto\s+\w+',
    ]},
    'error_handling': {'patterns': [
        r'\breturn\s+-', r'\berrno\b', r'\bgoto\b', r'\berr(or)?\b',
        r'\bfail', r'\b(throw|catch|except|raise|panic|unwrap)\b',
        r'==\s*NULL', r'!=\s*NULL', r'<\s*0', r'==\s*-1',
    ]},
    'kernel_privilege': {'languages': ('c',), 'patterns': [
        r'\bcopy(in|out)(str)?\b', r'copy_(from|to)_user', r'\bioctl',
        r'\bsuser\b', r'\bpriv_', r'\bcred\b', r'\bcapable\b',
        r'\bsys_\w+', r'\buio\b', r'\bp_ucred', r'\bpledge\b',
        r'\bunveil\b', r'\bmbuf\b', r'\bsysctl',
    ]},
    'supply_chain': {'patterns': [
        r'(passw|secret|token|api_?key)\w*\s*=\s*["\']', r'https?://',
        r'\b(system|popen|exec\w*|dlopen|LoadLibrary)\b', r'\bgetenv\b',
        r'\b(download|update|install|plugin|verify_?sig)',
        r'-----BEGIN', r'\bchmod\b', r'/tmp/',
    ]},
}


def select_lenses(
    body: str,
    language: str,
    configured: list[str],
    core: list[str],
    gating: bool = True,
) -> list[str]:
    """
    Which of the configured lenses are worth running on this function.

    Core lenses come first and always run (when the language has that
    bug class at all); the others run only if the body matches one of
    the lens's relevance patterns. With gating off, every configured
    lens applicable to the language runs.
    """
    selected: list[str] = []
    for lens in sorted(configured, key=lambda name: name not in core):
        relevance = LENS_RELEVANCE.get(lens)
        if relevance is None:
            selected.append(lens)       # unknown to gating: never drop it
            continue
        languages = relevance.get('languages')
        if languages and language not in languages:
            continue
        patterns = relevance.get('patterns')
        if not gating or lens in core or patterns is None \
                or _matches_any(body, patterns):
            selected.append(lens)
    return selected


def effective_max_group_tokens(
    configured: int,
    context_window: int,
    max_output_tokens: int,
    scale: bool = True,
) -> int:
    """
    Pass 5 group budget. The configured value was sized for a 16K
    window; with a large-context model, longer call chains can be
    analysed whole, so the budget grows to half of what the window
    leaves (capped: beyond ~60K tokens of code a single prompt loses
    focus).
    """
    if not scale or context_window <= 0:
        return configured
    room = (context_window - max_output_tokens - 3000) // 2
    return max(configured, min(60000, room))


@functools.lru_cache(maxsize=None)
def _combined(patterns: tuple[str, ...]) -> re.Pattern:
    return re.compile('|'.join(f'(?:{p})' for p in patterns), re.IGNORECASE)


def _matches_any(text: str, patterns: list[str]) -> bool:
    """True if any of the patterns matches the text (case-insensitive)."""
    # One search with the patterns as alternatives, not one per pattern:
    # Pass 3 runs this over every function body, several lists each, and
    # the per-pattern form dominated its run time.
    return bool(patterns) and _combined(tuple(patterns)).search(text) is not None


def _rows_by_id(cursor: sqlite3.Cursor, query: str, ids: list[int],
               chunk: int = 900) -> list[tuple]:
    """Run `query` (with one "IN ({})") over `ids` in chunks that stay
    under SQLite's bound-parameter limit."""
    rows: list[tuple] = []
    for i in range(0, len(ids), chunk):
        part = ids[i:i + chunk]
        rows += cursor.execute(
            query.format(','.join('?' * len(part))), part).fetchall()
    return rows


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
        if '::' in name:
            # A C++ method defined outside its class is extracted as
            # "Class::Method", but call sites are recorded by bare name
            # (extractor.extract_call_sites): without this alias no call
            # to such a method resolved.
            name_index[(name.rsplit('::', 1)[-1], lang)].append(
                (func_id, file_id, directory))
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

    # Edges resolved by cflow (stored by sast.run_cflow) come from the
    # real preprocessor, so they join the graph at full confidence and
    # upgrade a tree-sitter guess for the same pair.
    for caller_id, callee_id in cursor.execute(
        "SELECT caller_id, callee_id FROM call_edges WHERE source = 'cflow'"
    ).fetchall():
        if caller_id in G and callee_id in G:
            G.add_edge(caller_id, callee_id, confidence=1.0)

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
    boosts: dict[int, float] = {}
    sources: set[int] = set()

    # Per-function facts, fetched once (not one query per function).
    meta = {
        row[0]: row[1:]
        for row in cursor.execute(
            """
            SELECT f.id, f.name, f.params, fi.last_modified, f.body,
                   f.token_count
            FROM functions f JOIN files fi ON f.file_id = fi.id
            """
        ).fetchall()
    }
    recent_cutoff = _recent_cutoff(
        [m[2] for m in meta.values()], config.recent_days
    )
    sast_counts = dict(cursor.execute(
        """
        SELECT f.id, COUNT(*) FROM sast_findings sf
        JOIN functions f ON sf.file_id = f.file_id
        WHERE sf.line_start >= f.start_line AND sf.line_start <= f.end_line
        GROUP BY f.id
        """
    ).fetchall())

    for func_id in G.nodes():
        node_data = G.nodes[func_id]
        lang = node_data.get('language', 'c')
        score = 0.0

        if func_id not in meta:
            continue
        name, params, last_modified, body, token_count = meta[func_id]
        body = code_only(body, lang)

        # Factor: handles untrusted input (network, files, wire data);
        # input from the invoking user counts for less.
        is_source = _matches_any(body, INPUT_PATTERNS.get(lang, []))
        if is_source:
            score += config.handles_user_input
        elif _matches_any(body, LOCAL_INPUT_PATTERNS.get(lang, [])):
            score += config.local_input
            is_source = True
        if is_source:
            sources.add(func_id)

        # Ordering boosts (do not change the 0-100 risk score).
        boost = 0.0
        if PARSER_NAME_PATTERN.search(name or ''):
            boost += config.parser_like * (
                1.0 if BUFFER_PARAMS_PATTERN.search(params or '') else 0.5
            )
        elif BUFFER_PARAMS_PATTERN.search(params or ''):
            boost += config.parser_like * 0.5
        if recent_cutoff and last_modified and last_modified >= recent_cutoff:
            boost += config.recently_changed
        boosts[func_id] = boost

        # Factor: contains dangerous APIs
        is_sink = _matches_any(body, DANGEROUS_APIS.get(lang, []))
        if is_sink:
            score += config.dangerous_apis
        # Kept on the node for form_function_groups (taint paths run
        # from these sources to these sinks).
        node_data['input_source'] = is_source
        node_data['dangerous_sink'] = is_sink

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
        sast_count = sast_counts.get(func_id, 0)
        if sast_count > 0:
            score += min(config.has_sast_findings, sast_count * 3)

        # Factor: large/complex function
        if token_count > 500:
            score += config.large_function

        # Factor: concurrency primitives (locks, threads, atomics)
        # Functions touching concurrency are much more likely to have
        # subtle bugs (races, deadlocks, ordering violations)
        if _matches_any(body, CONCURRENCY_PATTERNS):
            score += 10

        boosts[func_id] += score          # uncapped indicator sum
        scores[func_id] = min(score, 100)

    # Reachability from untrusted input: a function a few calls
    # downstream of where input enters is attack surface even if it
    # never calls recv() itself. Nearer is worth more.
    for func_id, distance in _distance_from(G, sources, max_depth=3).items():
        if func_id in boosts and distance > 0:
            boosts[func_id] += config.reachable_from_input / distance

    # Bulk update DB
    cursor.executemany(
        'UPDATE functions SET risk_score = ?, priority = ? WHERE id = ?',
        [(score, boosts.get(fid, score), fid) for fid, score in scores.items()]
    )
    db.commit()

    return scores


def _distance_from(G: nx.DiGraph, sources: set[int], max_depth: int) -> dict[int, int]:
    """Multi-source BFS along call edges: node -> calls from nearest source."""
    distance = {s: 0 for s in sources if s in G}
    frontier = set(distance)
    for depth in range(1, max_depth + 1):
        next_frontier: set[int] = set()
        for node in frontier:
            for callee in G.successors(node):
                if callee not in distance:
                    distance[callee] = depth
                    next_frontier.add(callee)
        frontier = next_frontier
        if not frontier:
            break
    return distance


def _recent_cutoff(dates: list[Optional[str]], recent_days: int) -> Optional[str]:
    """
    ISO date `recent_days` before the newest file change in the
    repository (not before today: a snapshot cloned years after its last
    commit still has a "recently changed" part). None without git dates.
    """
    from datetime import datetime, timedelta
    newest = max((d for d in dates if d), default=None)
    if not newest or recent_days <= 0:
        return None
    try:
        newest_dt = datetime.fromisoformat(newest)
    except ValueError:
        return None
    return (newest_dt - timedelta(days=recent_days)).isoformat()


# ─── Function grouping ───────────────────────────────────────

# Each further taint-path group from the same source ranks this much
# lower (0.97**23 is about one half).
TAINT_GROUP_RANK_DECAY = 0.97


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
    stats = {'taint_path': 0, 'taint_path_subsumed': 0, 'mutual_recursion': 0}

    # Groups are formed once per database. Re-forming them on a resumed
    # scan would duplicate every group (and its findings).
    existing = cursor.execute(
        "SELECT group_type, COUNT(*) FROM function_groups GROUP BY group_type"
    ).fetchall()
    if existing:
        stats.update({row[0]: row[1] for row in existing})
        stats['reused_existing'] = True
        return stats

    # Cache token counts to avoid repeated DB queries
    token_counts: dict[int, int] = {}
    priorities: dict[int, float] = {}
    for row in cursor.execute(
        'SELECT id, token_count, priority FROM functions'
    ).fetchall():
        token_counts[row[0]] = row[1]
        priorities[row[0]] = row[2] or 0.0

    # Input sources and dangerous sinks, as compute_risk_scores marked
    # them on the nodes (matched here only for nodes it did not see).
    sources: set[int] = set()
    sinks: set[int] = set()
    unmarked = [n for n, data in G.nodes(data=True) if 'input_source' not in data]
    bodies = dict(_rows_by_id(
        cursor, 'SELECT id, body FROM functions WHERE id IN ({})', unmarked))
    for func_id, data in G.nodes(data=True):
        if 'input_source' in data:
            is_source, is_sink = data['input_source'], data['dangerous_sink']
        elif func_id in bodies:
            lang = data.get('language', 'c')
            body = code_only(bodies[func_id], lang)
            is_source = _matches_any(body, INPUT_PATTERNS.get(lang, [])) \
                or _matches_any(body, LOCAL_INPUT_PATTERNS.get(lang, []))
            is_sink = _matches_any(body, DANGEROUS_APIS.get(lang, []))
        else:
            continue
        if is_source:
            sources.add(func_id)
        if is_sink:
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

        # A shortest path (one per pair, to avoid combinatorial
        # explosion) to every sink within depth 5, from a single BFS.
        paths = nx.single_source_shortest_path(G_high_conf, source, cutoff=5)
        candidates = {}
        for sink in sorted(sinks & paths.keys(), key=lambda n: (len(paths[n]), n)):
            path = paths[sink]
            if len(path) < 2:
                continue
            total_tokens = sum(token_counts.get(fid, 0) for fid in path)
            if total_tokens <= max_group_tokens:
                candidates[sink] = (path, total_tokens)
        # The paths from one BFS form a tree: the path to a sink that
        # lies on the way to another sink is a prefix of that path. The
        # longer group shows the model every function of the shorter
        # one, so the shorter one would be a near-duplicate model call
        # (on openssh-portable, 31% of all taint-path groups).
        subsumed = {
            node for path, _ in candidates.values() for node in path[1:-1]}
        kept = []
        for sink, (path, total_tokens) in candidates.items():
            if sink in subsumed:
                stats['taint_path_subsumed'] += 1
                continue
            kept.append((sink, path, total_tokens))
        # One source can reach hundreds of sinks (each program's main()
        # in openssh-portable: 200+ groups apiece, all scored with the
        # source's own high priority). Ranked by the maximum over the
        # path alone, they would fill the head of the queue ahead of
        # every other source's best chain. Order a source's groups by
        # what lies beyond the source and let each further one lose a
        # little rank, so the sources' best chains interleave. Nothing
        # is dropped; only the order a time budget cuts changes.
        kept.sort(key=lambda k: (
            -max(priorities.get(fid, 0.0) for fid in k[1][1:]), len(k[1]), k[0]))
        for rank, (sink, path, total_tokens) in enumerate(kept):
            # Sinks inside the path (whose own groups were subsumed)
            # are named, so the prompt does not steer the model to the
            # last function alone.
            meta = {'source_id': source, 'sink_id': sink}
            inner_sinks = [fid for fid in path[:-1] if fid in sinks]
            if inner_sinks:
                meta['inner_sink_ids'] = inner_sinks
            cursor.execute(
                """
                INSERT INTO function_groups
                    (group_type, function_ids, total_tokens, metadata,
                     risk_score, scan_status)
                VALUES ('taint_path', ?, ?, ?, ?, 'pending')
                """,
                (
                    json.dumps(path),
                    total_tokens,
                    json.dumps(meta),
                    max(priorities.get(fid, 0.0) for fid in path)
                    * TAINT_GROUP_RANK_DECAY ** rank,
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
                (group_type, function_ids, total_tokens, risk_score,
                 scan_status)
            VALUES ('mutual_recursion', ?, ?, ?, 'pending')
            """,
            (json.dumps(scc_list), total_tokens,
             max(priorities.get(fid, 0.0) for fid in scc_list))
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

