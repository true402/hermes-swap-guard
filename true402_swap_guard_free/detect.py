"""Does this tool call BUY a token, and which one, on which chain?

Pure: no network, no Hermes import, so every rule is unit-tested. A port of the OpenClaw guard's
detect.ts (same rules, same tests), so both guards answer the same command the same way.

Fail-closed by construction. Commit review of the TypeScript guard found six ways in a row to make a
hand-rolled shell parser misread a command (quotes, comments, $'…', operators inside quotes), so
nothing here relies on parsing shell correctly. A misreading can only ADD checks, never remove one:
- the command is a trade if ANY part of it uses a trade verb;
- the token is checked on the default chain AND every supported chain named anywhere (comments
  included); an unsupported chain named anywhere is also reported;
- the one exemption (the token being SOLD is not checked, so a rug's holder can still exit) applies only
  when the command is unambiguous: no `#`, no `$'…'`, balanced quotes, and every mention of the token
  on the sell side. Otherwise every address is checked.
Known limit: a token passed through a shell variable is not seen.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional

CHAINS = ("base", "ethereum", "bsc", "solana")
EVM_CHAINS = ("base", "ethereum", "bsc")
UNSUPPORTED = "unsupported"
# The `token` of the target that stands for parameters the walk did not reach.
UNREAD = "unread parameters"


@dataclass(frozen=True)
class TradeTarget:
    chain: str  # one of CHAINS, or UNSUPPORTED (a chain true402 does not serve: reported, never guessed)
    token: str
    # The command also names this token on the SELL side in an ambiguous way: a danger verdict then
    # asks the user instead of blocking (blocking the exit from a rug would trap its holder).
    maybe_sold: bool = False


EVM_ADDRESS = re.compile(r"0x[a-fA-F0-9]{40}\b")
# Base58, 32–44 characters: a Solana mint. Only trusted where a parameter or flag NAMES a token.
SOLANA_MINT = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")

TRADE_VERB = re.compile(
    r"\b(swap|swaps|buy|buys|trade|snipe|ape|purchase|enter|market-buy|limit-buy)\b|tradr-enter|--token-out|--output-mint|--buy-token",
    re.I,
)
# The same verbs inside a snake_case command (`jupiter_swap 0x…`). Lower case only: an environment
# variable such as SWAP_ROUTER=0x… is not an order.
SNAKE_VERB = re.compile(r"(?<![a-zA-Z0-9])(swap|swaps|buy|buys|trade|snipe|ape|purchase)(?![a-zA-Z0-9])")
TRADE_TOOL = re.compile(r"(swap|buy|trade|snipe|purchase|order)", re.I)

# Parameter names, compared lower-cased with separators removed (`token_out` = `tokenOut`).
# The token being RECEIVED.
OUT_KEYS = {"tokenout", "tokensout", "outputmint", "outputtoken", "outputtokens", "totoken", "buytoken", "tokentobuy", "mintout", "outmint"}
# A token, with no direction (single-token buy tools).
TOKEN_KEYS = {"token", "tokenaddress", "mint"}
# Often the token, but also used for other contracts: read only when no key above names one to check.
CONTRACT_KEYS = {"ca", "contract", "contractaddress", "asset"}
# The token being SOLD or spent: never a target (blocking the exit from a rug would trap its holder).
IN_FIELD = re.compile(
    r"^(from|in|input|sell|src|source|spend|pay|payment)(token|tokens|mint|asset|currency|coin)$"
    r"|^(token|tokens|mint|asset|currency|coin)(in|from|tosell)$|^(inmint|from|in|sell|src|source|spend)$")
# Parameter names whose address is a PERSON, never the token.
PARTY_KEYS = re.compile(r"recipient|receiver|wallet|owner|sender|spender|fromaddress|payer|beneficiary|account|user")
# Contracts a trade goes THROUGH. Like a party, an address under one is not the token.
VENUE_KEYS = re.compile(r"pool|pair|router|factory|hook")
CHAIN_KEYS = ("chain", "network", "chainid", "cluster")
SIDE_KEYS = ("side", "action", "direction", "type")

# Bounds of the walk through nested parameters: a hostile payload cannot make it expensive.
MAX_DEPTH = 16
MAX_NODES = 20_000

IN_FLAGS = ["token-in", "input-mint", "from-token", "sell-token", "from", "in"]
OUT_FLAGS = ["token-out", "output-mint", "to-token", "buy-token", "mint", "token", "ca"]

SKIP = {
    "0x0000000000000000000000000000000000000000",
    "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",  # native-asset sentinel
    "0x4200000000000000000000000000000000000006",  # WETH (Base)
    "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",  # USDC (Base)
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",  # WETH (Ethereum)
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",  # USDC (Ethereum)
    "0xdac17f958d2ee523a2206206994597c13d831ec7",  # USDT (Ethereum)
    "0x6b175474e89094c44da98b954eedeac495271d0f",  # DAI (Ethereum)
    "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c",  # WBNB
    "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d",  # USDC (BSC)
    "0x55d398326f99059ff775485246999027b3197955",  # USDT (BSC)
    "so11111111111111111111111111111111111111112",  # wrapped SOL
    "epjfwdd5aufqssqem2qn1xzybapc8g4wegggkzwytdt1v",  # USDC (Solana)
    "es9vmfrzacermjfrf4h2fyd4kconky11mcce8benwnyb",  # USDT (Solana)
}

CHAIN_NAMES = {
    "base": "base", "8453": "base",
    "ethereum": "ethereum", "eth": "ethereum", "homestead": "ethereum", "1": "ethereum",
    "bsc": "bsc", "bnb": "bsc", "binance": "bsc", "bnbchain": "bsc", "bnbsmartchain": "bsc", "binancesmartchain": "bsc",
    "smartchain": "bsc", "56": "bsc",
    "solana": "solana", "sol": "solana", "solana:5eykt4usfv8p8njdtrepy1vzqkqzkvdp": "solana",
}
# Test networks by name or chain id. One of these anywhere overrides a mainnet name beside it.
TESTNET = re.compile(r"test|dev|local|sepolia|goerli|holesky|hoodi|chapel")
TESTNET_IDS = {"84532", "11155111", "17000", "560048", "97"}
# A bare "mainnet" names Ethereum for a 0x address and Solana for a mint (see _target).
MAINNET = "mainnet"

_SEGMENTS = re.compile(r";|&&?|\|\|?|\n")


def _norm(k: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(k).lower())


def _chain_key(v: Any) -> str:
    """One spelling per chain value: no case, no separators, hex ids in decimal, no `eip155:`."""
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    s = re.sub(r"^eip155:", "", re.sub(r"[\s_-]+", "", str(v).lower()))
    return str(int(s, 16)) if re.fullmatch(r"0x[0-9a-f]{1,12}", s) else s


def _read_chain(v: Any) -> Optional[str]:
    if v is None or v == "":
        return None
    s = _chain_key(v)
    if s == "mainnet":
        return MAINNET
    if s == "mainnetbeta":
        return "solana"
    return CHAIN_NAMES.get(re.sub(r":?mainnet(beta)?$", "", s), UNSUPPORTED)


def _chain_of(o: dict) -> Optional[str]:
    """The chain an object names: a test network wins, then the first value more precise than "mainnet"."""
    by_key = {_norm(k): v for k, v in o.items()}
    values = []
    for k in CHAIN_KEYS:
        v = by_key.get(k)
        if isinstance(v, (list, tuple)):
            v = v[0] if len(v) == 1 and not isinstance(v[0], (list, tuple)) else "several"
        if isinstance(v, dict):  # a chain object: {"id": 8453, "name": "Base"}
            v = next((v[n] for n in ("id", "chainId", "name") if v.get(n) is not None), None)
        if _read_chain(v) is not None:
            values.append(v)
    if any(TESTNET.search(_chain_key(v)) or _chain_key(v) in TESTNET_IDS for v in values):
        return UNSUPPORTED
    reads = [_read_chain(v) for v in values]
    return next((c for c in reads if c != MAINNET), reads[0] if reads else None)


def _skip(token: str) -> bool:
    return token.lower() in SKIP


def _is_evm(s: str) -> bool:
    return re.fullmatch(r"0x[a-fA-F0-9]{40}", s) is not None


def _flags(seg: str, names: list[str]) -> list[str]:
    out: list[str] = []
    for n in names:
        out += [m.group(1) for m in re.finditer(rf"--{re.escape(n)}(?:=|\s+)['\"]?([^\s'\"]+)", seg, re.I)]
    return out


def _chain_flags(cmd: str) -> list[Optional[str]]:
    """Chain flag values, quoted names with spaces included ("Base Mainnet")."""
    pat = r"""--(?:chain|network|chain-?id|cluster)(?:=|\s+)(?:"([^"\n]*)"|'([^'\n]*)'|['"]?([^\s'"]+))"""
    return [_read_chain(next(g for g in m.groups() if g is not None)) for m in re.finditer(pat, cmd, re.I)]


def _command_of(params: dict) -> Optional[str]:
    for k in ("command", "cmd", "script", "input"):
        if isinstance(params.get(k), str):
            return params[k]
    return None


def detect_trade(tool_name: str, params: dict, default_chain: str = "base") -> list[TradeTarget]:
    """The tokens a tool call would buy, or [] when it is not a buy (or names no token we can check)."""
    found: list[TradeTarget] = []
    cmd = _command_of(params)
    # Any tool's command-like string is read: a false positive costs one check and never blocks alone.
    if cmd is not None:
        found += _from_command(cmd, default_chain)
    # A trade tool is read from its structured parameters too, so a string field that happens to be
    # called `input` can never hide them.
    if TRADE_TOOL.search(tool_name or ""):
        found += _from_params(params, default_chain)
    seen: set[str] = set()
    out: list[TradeTarget] = []
    for t in found:
        k = f"{t.chain}:{t.token.lower()}"
        if k not in seen:
            seen.add(k)
            out.append(t)
    return out


def _awal_sold(seg: str) -> Optional[str]:
    """`awal trade <amount> <from> <to>`: <from> is what is being sold (awal's syntax only)."""
    if not re.search(r"\bawal\b", seg):
        return None
    m = re.search(r"\btrade\s+(\S+)\s+(\S+)\s+(\S+)", seg)
    return m.group(2).replace("'", "").replace('"', "") if m else None


def _from_command(cmd: str, default_chain: str) -> list[TradeTarget]:
    if not TRADE_VERB.search(cmd) and not SNAKE_VERB.search(cmd):
        return []

    named = _chain_flags(cmd)
    unsupported_named = UNSUPPORTED in named
    # The default chain is ALWAYS checked: a chain flag (perhaps inside a comment) can add chains but
    # never remove the one the token most likely lives on. Named chains first.
    evm_named = ["ethereum" if c == MAINNET else c for c in named]
    evm_chains = list(dict.fromkeys([c for c in evm_named if c in EVM_CHAINS] + [default_chain]))

    unambiguous = not re.search(r"#|\$'", cmd) and cmd.count('"') % 2 == 0 and cmd.count("'") % 2 == 0
    sold_any = {v.lower() for v in _flags(cmd, IN_FLAGS)}
    for seg in _SEGMENTS.split(cmd):
        s = _awal_sold(seg)
        if s:
            sold_any.add(s.lower())
    sold: dict[str, int] = {}
    if unambiguous:
        for v in _flags(cmd, IN_FLAGS):
            sold[v.lower()] = sold.get(v.lower(), 0) + 1
        for seg in _SEGMENTS.split(cmd):
            s = _awal_sold(seg)
            if s:
                sold[s.lower()] = sold.get(s.lower(), 0) + 1

    lower = cmd.lower()

    def keep(v: str) -> bool:
        return not _skip(v) and sold.get(v.lower(), 0) < lower.count(v.lower())

    # maybe_sold (danger then ASKS) only where the command really is unclear: an ambiguous command that
    # names the token on the sell side and NO buy flag names it.
    bought_by_flag = {v.lower() for v in _flags(cmd, OUT_FLAGS)}

    def mark(t: TradeTarget) -> TradeTarget:
        tok = t.token.lower()
        if not unambiguous and tok in sold_any and tok not in bought_by_flag:
            return TradeTarget(t.chain, t.token, True)
        return t

    out: list[TradeTarget] = []
    evm = [a for a in dict.fromkeys(m.group(0) for m in EVM_ADDRESS.finditer(cmd)) if keep(a)]
    # Every EVM address that is not a major or the token being sold. A recipient wallet that slips in
    # comes back "not a token", which the guard lets through.
    for chain in evm_chains:
        out += [mark(TradeTarget(chain, a)) for a in evm]
    if unsupported_named:
        out += [mark(TradeTarget(UNSUPPORTED, a)) for a in evm]

    def push_mint(token: str) -> None:
        out.append(mark(TradeTarget("solana", token)))
        if unsupported_named:
            out.append(mark(TradeTarget(UNSUPPORTED, token)))

    # A mint a buy flag names is checked unless every chain named is an EVM one we know.
    chains = [c for c in named if c is not None]
    only_evm = bool(chains) and all(c in EVM_CHAINS for c in chains)
    for v in [] if only_evm else _flags(cmd, OUT_FLAGS):
        if SOLANA_MINT.match(v) and keep(v):
            push_mint(v)
    # A bare mint is trusted when Solana is named, or when the chain is unclear ("mainnet", a name we do
    # not know) and no 0x address could be the token instead.
    solana_named, mainnet_named = "solana" in named, MAINNET in named
    if solana_named or ((mainnet_named or unsupported_named) and not EVM_ADDRESS.search(cmd)):
        words = dict.fromkeys(re.sub(r"^[^=]*=", "", w).replace("'", "").replace('"', "")
                              for w in re.split(r"[\s;|&`()]+", cmd))
        for w in words:
            if not SOLANA_MINT.match(w) or not keep(w):
                continue
            if solana_named or mainnet_named:
                push_mint(w)
            else:
                out.append(mark(TradeTarget(UNSUPPORTED, w)))
    return out


class _Order:
    """One order: what it sells. An object inside it belongs to it; a sibling object is another order."""

    def __init__(self, parent: Optional["_Order"] = None):
        self.sold: set[str] = set()
        self.parent = parent

    def sells(self, token: str) -> bool:
        o: Optional[_Order] = self
        while o:
            if token.lower() in o.sold:
                return True
            o = o.parent
        return False


@dataclass(frozen=True)
class _Candidate:
    token: str
    chain: Optional[str]
    order: _Order


@dataclass(frozen=True)
class _Context:
    """What the keys above a value say about it."""
    order: _Order
    role: str = "none"  # none | in | out | to | token | other
    chain: Optional[str] = None
    selling: bool = False


def _role_of(key: str, parent: str) -> str:
    if key in OUT_KEYS:
        return "out"
    if parent == "in" or IN_FIELD.search(key):
        return "in"
    if parent == "other" or PARTY_KEYS.search(key) or VENUE_KEYS.search(key):
        return "other"
    if key == "to":
        return "to"
    return "token" if key in TOKEN_KEYS else "none"


def _from_params(params: dict, default_chain: str) -> list[TradeTarget]:
    """Structured parameters, nested objects and arrays included. Every token named as RECEIVED is a
    target; a token the same order SELLS never is; one sold by another order is asked about. Less explicit keys count only when nothing more explicit
    does, so a router in `to` cannot hide the token and a pool address is not taken for one."""
    out: list[_Candidate] = []
    token: list[_Candidate] = []
    contract: list[_Candidate] = []
    address: list[_Candidate] = []
    to: list[_Candidate] = []
    sold_anywhere: set[str] = set()
    chains: dict[str, None] = {}
    unread = False

    def sell(v: str, order: _Order) -> None:
        order.sold.add(v.lower())
        sold_anywhere.add(v.lower())

    def leaf(key: str, raw: str, ctx: _Context) -> None:
        v = raw.strip()
        if not _is_evm(v) and not SOLANA_MINT.match(v):
            return
        c = _Candidate(v, ctx.chain, ctx.order)
        named = key in TOKEN_KEYS
        generic = key in CONTRACT_KEYS or key == "address"
        if key in OUT_KEYS:
            out.append(c)
        elif IN_FIELD.search(key) or ((named or generic) and ctx.role == "in"):
            sell(v, ctx.order)
        elif ctx.role == "in":
            return
        elif (named and ctx.role == "to") or ((named or generic) and ctx.role == "out"):
            out.append(c)
        elif (named or generic) and ctx.selling:
            # `side: sell` beside a token with no direction: it is the one being sold.
            sell(v, ctx.order)
        elif named or (generic and ctx.role == "token"):
            token.append(c)
        elif ctx.role == "other":  # a person's or a pool's address
            return
        elif key == "to" or (generic and ctx.role == "to"):
            to.append(c)
        elif key == "address":
            address.append(c)
        elif generic:
            contract.append(c)

    # Breadth first, so the parameters nearest the top are read before the node limit is reached.
    queue: list[tuple[str, Any, int, _Context]] = [("", params, 0, _Context(_Order()))]

    def add(key: str, value: Any, depth: int, ctx: _Context) -> None:
        nonlocal unread
        if len(queue) < MAX_NODES and depth <= MAX_DEPTH:
            queue.append((key, value, depth, ctx))
        elif isinstance(value, (dict, list, tuple)) or (isinstance(value, str) and value):
            unread = True

    for key, value, depth, ctx in queue:  # grows while it is read
        if isinstance(value, str):
            leaf(key, value, ctx)
        elif isinstance(value, (list, tuple)):
            # `path: [sold, …, bought]`: only its last token is received.
            if key == "path" and len(value) > 1 and all(isinstance(x, str) for x in value):
                add("tokenout", value[-1], depth + 1, ctx)
            else:
                for x in value:
                    add(key, x, depth + 1, ctx)
        elif isinstance(value, dict):
            own = _chain_of(value)
            if own:
                chains[own] = None
            entries = [(_norm(k), v) for k, v in value.items()]
            selling = ctx.selling or any(k in SIDE_KEYS and isinstance(v, str) and v.strip().lower() == "sell" for k, v in entries)
            role = _role_of(key, ctx.role)
            # `tokenIn: { address }` describes this order's own sale, so it is not an order of its own.
            child = _Context(ctx.order if role == "in" else _Order(ctx.order), role, own or ctx.chain, selling)
            for k, v in entries:
                if k in CHAIN_KEYS or (isinstance(v, str) and PARTY_KEYS.search(k)):
                    continue
                add(k, v, depth + 1, child)

    def targets(cs: list[_Candidate], maybe_sold: bool = False) -> list[TradeTarget]:
        # No chain on the way down to the token: use the ones named elsewhere in the call.
        return [TradeTarget(t.chain, t.token, maybe_sold or (cs is not out and c.token.lower() in sold_anywhere)) for c in cs
                for ch in ([c.chain] if c.chain or not chains else list(chains))
                for t in _target(c.token, ch, default_chain)]

    def unsold(cs: list[_Candidate]) -> list[_Candidate]:
        return [c for c in cs if not c.order.sells(c.token)]

    rest = [TradeTarget(UNSUPPORTED, UNREAD)] if unread else []

    if out:
        # A token with no direction beside an explicit bought one may be the one being sold: a danger
        # verdict then asks instead of blocking.
        bought = {c.token.lower() for c in out}
        return targets(out) + targets([c for c in unsold(token) if c.token.lower() not in bought], True) + rest
    for cs in (token, contract):
        t = targets(unsold(cs))
        if t:
            return t + rest
    return targets(unsold(address)) + ([] if token or contract else targets(to)) + rest


def _target(v: str, chain: Optional[str], default_chain: str) -> list[TradeTarget]:
    if _skip(v):
        return []
    if _is_evm(v):
        return [TradeTarget("ethereum" if chain == MAINNET else chain if chain and chain != "solana" else default_chain, v)]
    # A mint on a chain we do not recognise is reported, never dropped; only an EVM chain rules it out.
    if chain == UNSUPPORTED:
        return [TradeTarget(chain, v)]
    return [TradeTarget("solana", v)] if chain in (None, "solana", MAINNET) else []
