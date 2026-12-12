"""Domain-oriented masking (DOM) of AES (core V3), as a bit-exact model.

Why V2 leaks at gate level
--------------------------
A Trichina gate is secure only if its wires settle in the order of the XOR
chain. In an FPGA they do not, and a glitch shows the unmasked product for a
few nanoseconds (milestone 7). Domain-oriented masking (Gross, Mangard and
Korak, 2016) fixes this with registers instead of wiring order:

    c0 = a0*b0  xor  [a0*b1 xor z]reg        c1 = a1*b1  xor  [a1*b0 xor z]reg

Share 0 and share 1 are two "domains". A cross-domain product a0*b1 is
masked with the fresh nibble z and stored in a flip-flop BEFORE it meets
anything from domain 0 again, so a glitch can only mix values that are
already independent of the secret.

Three rules come with it, and the S-box below follows all of them:
  1. a gate whose two inputs come from the same sharing (d^2 * d^4, or
     ah * d^-1) gets a REFRESHED copy of one input, held in its own
     register (refresh nibbles r1, r2, ra, rs);
  2. the shares of an intermediate are integrated (inner XOR cross term)
     and REGISTERED before they feed a second non-linear layer (layer B);
  3. no gate sees bits from both shares of the S-box input through a
     combinational path: the state is stored in the composite-field basis,
     so the first product reads its operands straight from flip-flops.
tests/test_dom.py removes each rule in turn and checks that the probe test
of this module catches it.

Pipeline of one S-box (each line is a bank of flip-flops, one enable each):

    state  t0, t1 = TO_TOWER(state shares)                       2 x 8 bits
    A      q_i = LAMBDA ah_i^2 + al_i^2 + ah_i al_i,  c0 = ah0 al1 + z0,
           c1 = ah1 al0 + z0,  ar_i = ah_i + ra,  sr_i = ah_i + al_i + rs
    B      d_i = q_i + c_i;  e2_i = d_i^2,  e4_i = d_i^4 + r1,  e8_i = d_i^8 + r2
    C      g_ii = e2_i e4_i,  g01 = e2_0 e4_1 + z2,  g10 = e2_1 e4_0 + z2
    D      d6_i = g_ii + g_ij;  k_ii = d6_i e8_i,  k01 = d6_0 e8_1 + z3, k10 ...
    E      v_i = k_ii + k_ij (= share i of d^-1);  h.. = ar . v + z4,
           l.. = sr . v + z5
    out    hi_i = h_ii + h_ij, lo_i = l_ii + l_ij,
           y0 = OUT_MAP(hi0 lo0) + 0x63,  y1 = OUT_MAP(hi1 lo1)

The registers of a layer load once per round, in their own cycle, so every
flip-flop changes value exactly once per round. One round takes 6 cycles
(A, B, C, D, E, state), one block 61. The refreshed copies ar, sr and e8
are not copied down the pipeline: layers A and B hold them until E and D
need them.

Randomness: nine nibbles per S-box and per round, 36 bits:
    k = 0 z0, 1 ra, 2 rs, 3 r1, 4 r2, 5 z2, 6 z3, 7 z4, 8 z5
so 16 x 36 = 576 bits per round and 128 + 5760 = 5888 bits per block.
"""

from __future__ import annotations

from typing import Callable, Dict, List, Sequence, Tuple

import numpy as np

from sca import aes_ref
from sca.masking import LAMBDA, MAP_IN, MAP_OUT, MUL16, SQ16, FROM_TOWER, _apply_matrix

RANDOM_NAMES = ("z0", "ra", "rs", "r1", "r2", "z2", "z3", "z4", "z5")
NIBBLES_PER_SBOX = len(RANDOM_NAMES)                        # 9
RND_BITS_PER_ROUND = 16 * 4 * NIBBLES_PER_SBOX              # 576
CYCLES_PER_ROUND = 6
CYCLES_PER_BLOCK = 1 + 10 * CYCLES_PER_ROUND                # 61
LAYERS = ("A", "B", "C", "D", "E")

MAP_FROM = np.array([_apply_matrix(FROM_TOWER, v) for v in range(256)], dtype=np.uint8)
POW = {1: SQ16, 2: SQ16[SQ16], 3: SQ16[SQ16[SQ16]]}        # a^(2^k), linear in GF(16)
_LAM_SQ = MUL16[LAMBDA][SQ16]                               # a -> LAMBDA a^2


# --------------------------------------------------------------------------
# a tiny netlist: inputs, combinational nodes, registers
class Graph:
    """Nodes in topological order. kind is "share" (an input flip-flop that
    holds part of a share of the secret), "rand" (a fresh random nibble),
    "comb" (combinational) or "reg" (a flip-flop of layer A..E)."""

    def __init__(self):
        self.kind: Dict[str, str] = {}
        self.args: Dict[str, Tuple[str, ...]] = {}
        self.fn: Dict[str, Callable] = {}
        self.layer: Dict[str, str] = {}

    def inp(self, name: str, kind: str) -> str:
        self.kind[name], self.args[name] = kind, ()
        return name

    def comb(self, name: str, fn: Callable, *args: str) -> str:
        self.kind[name], self.fn[name], self.args[name] = "comb", fn, args
        return name

    def reg(self, name: str, src: str, layer: str) -> str:
        self.kind[name], self.args[name], self.layer[name] = "reg", (src,), layer
        return name

    def names(self, kind: str) -> List[str]:
        return [n for n, k in self.kind.items() if k == kind]

    def evaluate(self, inputs: Dict[str, np.ndarray]) -> Dict[str, np.ndarray]:
        v: Dict[str, np.ndarray] = {}
        for n, k in self.kind.items():
            if k in ("share", "rand"):
                v[n] = np.asarray(inputs[n], dtype=np.uint8)
            elif k == "reg":
                v[n] = v[self.args[n][0]]
            else:
                v[n] = self.fn[n](*(v[a] for a in self.args[n]))
        return v

    def cone(self, node: str) -> set:
        """Glitch-extended probe on a node: every flip-flop (or input) whose
        value can reach the node through combinational logic only."""
        if self.kind[node] != "comb":
            return {node}
        out, todo = set(), list(self.args[node])
        while todo:
            n = todo.pop()
            if self.kind[n] == "comb":
                todo.extend(self.args[n])
            else:
                out.add(n)
        return out

    def support(self, node: str) -> set:
        """Every input (share or random) the value of the node depends on."""
        out, todo = set(), [node]
        while todo:
            n = todo.pop()
            if self.kind[n] in ("share", "rand"):
                out.add(n)
            else:
                todo.extend(self.args[n])
        return out


def _xor(*a):
    out = a[0]
    for b in a[1:]:
        out = out ^ b
    return out


def _mul(a, b):
    return MUL16[a, b]


def dom_sbox_graph(refresh: bool = True, integrate: bool = True,
                   tower_state: bool = True) -> Graph:
    """The DOM S-box. The three flags switch off one design rule each, for
    the negative tests: refresh=False drops r1 (d^2 and d^4 then come from
    the same sharing), integrate=False removes the registers of layer B,
    tower_state=False stores the state in the AES basis and maps it to the
    composite field with combinational logic in front of layer A."""
    g = Graph()
    if tower_state:
        ah0, al0 = g.inp("t0h", "share"), g.inp("t0l", "share")
        ah1, al1 = g.inp("t1h", "share"), g.inp("t1l", "share")
    else:
        x0, x1 = g.inp("x0", "share"), g.inp("x1", "share")
        t0 = g.comb("t0", lambda a: MAP_IN[a], x0)
        t1 = g.comb("t1", lambda a: MAP_IN[a], x1)
        ah0, al0 = g.comb("ah0", lambda a: a >> 4, t0), g.comb("al0", lambda a: a & 15, t0)
        ah1, al1 = g.comb("ah1", lambda a: a >> 4, t1), g.comb("al1", lambda a: a & 15, t1)
    r = {n: g.inp(n, "rand") for n in RANDOM_NAMES}

    # layer A: ah * al, and refreshed copies of ah and ah + al for layer E
    def inner_a(h, l):
        return _LAM_SQ[h] ^ SQ16[l] ^ MUL16[h, l]

    g.reg("q0", g.comb("q0_d", inner_a, ah0, al0), "A")
    g.reg("q1", g.comb("q1_d", inner_a, ah1, al1), "A")
    g.reg("c0", g.comb("c0_d", lambda a, b, z: MUL16[a, b] ^ z, ah0, al1, r["z0"]), "A")
    g.reg("c1", g.comb("c1_d", lambda a, b, z: MUL16[a, b] ^ z, ah1, al0, r["z0"]), "A")
    g.reg("ar0", g.comb("ar0_d", _xor, ah0, r["ra"]), "A")
    g.reg("ar1", g.comb("ar1_d", _xor, ah1, r["ra"]), "A")
    g.reg("sr0", g.comb("sr0_d", _xor, ah0, al0, r["rs"]), "A")
    g.reg("sr1", g.comb("sr1_d", _xor, ah1, al1, r["rs"]), "A")

    # layer B: integrate d, square it, refresh d^4 and d^8
    d0 = g.comb("d0", _xor, "q0", "c0")
    d1 = g.comb("d1", _xor, "q1", "c1")
    if refresh:
        p4 = lambda d, rr: POW[2][d] ^ rr            # noqa: E731
        r1 = r["r1"]
    else:
        p4 = lambda d: POW[2][d]                     # noqa: E731
        r1 = None
    stage_b = {}
    for i, d in ((0, d0), (1, d1)):
        e2 = g.comb(f"e2_{i}_d", lambda a: POW[1][a], d)
        e4 = g.comb(f"e4_{i}_d", p4, d, r1) if refresh else g.comb(f"e4_{i}_d", p4, d)
        e8 = g.comb(f"e8_{i}_d", lambda a, rr: POW[3][a] ^ rr, d, r["r2"])
        if integrate:
            stage_b[i] = (g.reg(f"e2_{i}", e2, "B"), g.reg(f"e4_{i}", e4, "B"),
                          g.reg(f"e8_{i}", e8, "B"))
        else:
            stage_b[i] = (e2, e4, e8)
    (e2_0, e4_0, e8_0), (e2_1, e4_1, e8_1) = stage_b[0], stage_b[1]

    # layer C: d^6 = d^2 * d^4
    g.reg("g00", g.comb("g00_d", _mul, e2_0, e4_0), "C")
    g.reg("g11", g.comb("g11_d", _mul, e2_1, e4_1), "C")
    g.reg("g01", g.comb("g01_d", lambda a, b, z: MUL16[a, b] ^ z, e2_0, e4_1, r["z2"]), "C")
    g.reg("g10", g.comb("g10_d", lambda a, b, z: MUL16[a, b] ^ z, e2_1, e4_0, r["z2"]), "C")

    # layer D: d^-1 = d^6 * d^8
    d6_0 = g.comb("d6_0", _xor, "g00", "g01")
    d6_1 = g.comb("d6_1", _xor, "g11", "g10")
    g.reg("k00", g.comb("k00_d", _mul, d6_0, e8_0), "D")
    g.reg("k11", g.comb("k11_d", _mul, d6_1, e8_1), "D")
    g.reg("k01", g.comb("k01_d", lambda a, b, z: MUL16[a, b] ^ z, d6_0, e8_1, r["z3"]), "D")
    g.reg("k10", g.comb("k10_d", lambda a, b, z: MUL16[a, b] ^ z, d6_1, e8_0, r["z3"]), "D")

    # layer E: the two nibbles of the inverse
    v0 = g.comb("v0", _xor, "k00", "k01")
    v1 = g.comb("v1", _xor, "k11", "k10")
    for pre, a0, a1, z in (("h", "ar0", "ar1", r["z4"]), ("l", "sr0", "sr1", r["z5"])):
        g.reg(f"{pre}00", g.comb(f"{pre}00_d", _mul, a0, v0), "E")
        g.reg(f"{pre}11", g.comb(f"{pre}11_d", _mul, a1, v1), "E")
        g.reg(f"{pre}01", g.comb(f"{pre}01_d", lambda a, b, zz: MUL16[a, b] ^ zz, a0, v1, z), "E")
        g.reg(f"{pre}10", g.comb(f"{pre}10_d", lambda a, b, zz: MUL16[a, b] ^ zz, a1, v0, z), "E")

    # output shares, AES basis
    affine_c = np.uint8(aes_ref.AFFINE_CONSTANT)
    g.comb("y0", lambda a, b, c, d: MAP_OUT[((a ^ b) << 4) | (c ^ d)] ^ affine_c,
           "h00", "h01", "l00", "l01")
    g.comb("y1", lambda a, b, c, d: MAP_OUT[((a ^ b) << 4) | (c ^ d)],
           "h11", "h10", "l11", "l10")
    return g


GRAPH = dom_sbox_graph()
# flip-flops of one S-box in the order of the "pipe" debug port of
# rtl/dom_sbox.vhd (first name = most significant nibble), 30 nibbles
PIPE_ORDER = ("q0", "q1", "c0", "c1", "ar0", "ar1", "sr0", "sr1",
              "e2_0", "e2_1", "e4_0", "e4_1", "e8_0", "e8_1",
              "g00", "g01", "g10", "g11",
              "k00", "k01", "k10", "k11",
              "h00", "h01", "h10", "h11", "l00", "l01", "l10", "l11")
LAYER_SLOTS = {L: [i for i, n in enumerate(PIPE_ORDER) if GRAPH.layer[n] == L] for L in LAYERS}


def sbox_inputs(t0: np.ndarray, t1: np.ndarray, rnd: np.ndarray) -> Dict[str, np.ndarray]:
    """Inputs of GRAPH from tower-basis shares and (..., 9) random nibbles."""
    t0, t1 = np.asarray(t0, dtype=np.uint8), np.asarray(t1, dtype=np.uint8)
    rnd = np.asarray(rnd, dtype=np.uint8) & 15
    inputs = {"t0h": t0 >> 4, "t0l": t0 & 15, "t1h": t1 >> 4, "t1l": t1 & 15}
    inputs.update({n: rnd[..., k] for k, n in enumerate(RANDOM_NAMES)})
    return inputs


def dom_sbox(x0, x1, rnd):
    """Output shares (AES basis) for input shares x0, x1 in the AES basis."""
    v = GRAPH.evaluate(sbox_inputs(MAP_IN[np.asarray(x0, np.uint8)],
                                   MAP_IN[np.asarray(x1, np.uint8)], rnd))
    return v["y0"], v["y1"]


# --------------------------------------------------------------------------
# first-order probe test (glitch-extended probes, one at a time)
def probe_test(graph: Graph, secrets: Sequence[int], n_per_secret: int, seed: int,
               batch: int = 1 << 18) -> List[dict]:
    """For every node, are the values of its glitch-extended probe
    independent of the S-box input?

    The probe of a node is the set of flip-flops in its combinational cone
    (Graph.cone). A random input of the cone that no other member depends
    on is independent of everything else in it and is left out (exact).
    For each probe, a chi-square test of independence between the secret
    (one row per value in `secrets`) and the joint value of the probe;
    z = (chi2 - dof) / sqrt(2 dof). A leak of a few percent of a bit gives
    z in the hundreds with the default sizes; uniform noise gives |z| < 4.
    """
    share_names = graph.names("share")
    probes, seen = [], set()
    for n in graph.kind:
        if graph.kind[n] == "rand":
            continue
        cone = graph.cone(n)
        drop = {c for c in cone if graph.kind[c] == "rand"
                and not any(c in graph.support(o) for o in cone - {c})}
        cone = tuple(sorted(cone - drop))
        if cone and cone not in seen:
            seen.add(cone)
            probes.append((n, cone))
    widths = {n: (8 if n in ("x0", "x1") else 4) for n in graph.kind}
    counts = [np.zeros((len(secrets), 1 << sum(widths[c] for c in cone)), dtype=np.int64)
              for _, cone in probes]
    rng = np.random.default_rng(seed)
    for row, x in enumerate(secrets):
        done = 0
        while done < n_per_secret:
            m = min(batch, n_per_secret - done)
            mask = rng.integers(0, 256, m, dtype=np.uint8)
            rnd = rng.integers(0, 16, (m, NIBBLES_PER_SBOX), dtype=np.uint8)
            x0 = np.uint8(x) ^ mask
            if "x0" in share_names:
                inputs = {"x0": x0, "x1": mask}
                inputs.update({nm: rnd[:, k] for k, nm in enumerate(RANDOM_NAMES)})
            else:
                inputs = sbox_inputs(MAP_IN[x0], MAP_IN[mask], rnd)
            v = graph.evaluate(inputs)
            for p, (_, cone) in enumerate(probes):
                key = np.zeros(m, dtype=np.int64)
                for c in cone:
                    key = (key << widths[c]) | v[c].astype(np.int64)
                counts[p][row] += np.bincount(key, minlength=counts[p].shape[1])
            done += m
    out = []
    for (node, cone), table in zip(probes, counts):
        table = table[:, table.sum(axis=0) > 0]
        expected = np.outer(table.sum(axis=1), table.sum(axis=0)) / table.sum()
        chi2 = float(((table - expected) ** 2 / expected).sum())
        dof = (table.shape[0] - 1) * (table.shape[1] - 1)
        z = (chi2 - dof) / np.sqrt(2 * dof) if dof else 0.0
        out.append({"node": node, "probe": list(cone), "dof": dof, "z": round(float(z), 2)})
    return out


# --------------------------------------------------------------------------
# the V3 core, vectorized over blocks
_SHIFT = np.array([0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11])


def _xtime(a):
    return ((a << 1) & 0xFF) ^ np.where(a & 0x80, 0x1B, 0).astype(np.uint8)


def _mix_columns(s: np.ndarray) -> np.ndarray:
    out = np.empty_like(s)
    for c in range(4):
        a = s[:, 4 * c:4 * c + 4]
        for i in range(4):
            out[:, 4 * c + i] = (a[:, i] ^ a[:, 0] ^ a[:, 1] ^ a[:, 2] ^ a[:, 3]
                                 ^ _xtime(a[:, i] ^ a[:, (i + 1) % 4]))
    return out


def core_registers(plaintexts, key: Sequence[int], mask, rnd_rounds) -> dict:
    """Values of every data flip-flop of V3, round by round.

    plaintexts, mask: (N, 16) bytes; rnd_rounds: (N, 10, 16, 9) nibbles.
    Returns t0, t1 (N, 11, 16): the state shares in the tower basis after
    the load edge (index 0) and after round r (index r); pipe (N, 10, 16,
    30): the S-box flip-flops of round r - 1 (index r - 1), in PIPE_ORDER.
    MAP_FROM[t0[:, 10] ^ t1[:, 10]] is the ciphertext.
    """
    pts = np.asarray(plaintexts, dtype=np.uint8)
    rnd_rounds = np.asarray(rnd_rounds, dtype=np.uint8)
    n = len(pts)
    rks = np.array(aes_ref.expand_key(list(key)), dtype=np.uint8)
    t0 = np.empty((n, 11, 16), dtype=np.uint8)
    t1 = np.empty((n, 11, 16), dtype=np.uint8)
    pipe = np.empty((n, 10, 16, len(PIPE_ORDER)), dtype=np.uint8)
    t0[:, 0] = MAP_IN[pts ^ rks[0] ^ mask]
    t1[:, 0] = MAP_IN[np.asarray(mask, dtype=np.uint8)]
    for r in range(1, 11):
        v = GRAPH.evaluate(sbox_inputs(t0[:, r - 1], t1[:, r - 1], rnd_rounds[:, r - 1]))
        pipe[:, r - 1] = np.stack([v[name] for name in PIPE_ORDER], axis=-1)
        y0, y1 = v["y0"][:, _SHIFT], v["y1"][:, _SHIFT]
        if r < 10:
            y0, y1 = _mix_columns(y0), _mix_columns(y1)
        t0[:, r] = MAP_IN[y0 ^ rks[r]]
        t1[:, r] = MAP_IN[y1]
    return {"t0": t0, "t1": t1, "pipe": pipe}


def ciphertexts(regs: dict) -> np.ndarray:
    return MAP_FROM[regs["t0"][:, 10] ^ regs["t1"][:, 10]]


_HW8 = np.array([bin(v).count("1") for v in range(256)], dtype=np.int64)


def register_traces(plaintexts, key, mask, rnd_rounds, chained: bool = False,
                    reset_every: int = 0, regs: dict | None = None) -> np.ndarray:
    """Register-model traces of V3: (N, 61) flip-flop flips per edge.

    Edge 0 loads the state; round r then takes edges 6(r-1)+1 .. 6r:
    layers A, B, C, D, E, then the state register. Each bank is compared
    with its own previous value (previous round, previous block if
    chained, zero after a reset), as the hardware does. The key register
    is left out, as in V2: with a fixed key it carries no data.
    """
    if regs is None:
        regs = core_registers(plaintexts, key, mask, rnd_rounds)
    t0, t1, pipe = regs["t0"], regs["t1"], regs["pipe"]
    n = len(t0)
    out = np.zeros((n, CYCLES_PER_BLOCK), dtype=np.int64)
    prev_t = np.zeros((n, 2, 16), dtype=np.uint8)
    prev_p = np.zeros((n, 16, len(PIPE_ORDER)), dtype=np.uint8)
    if chained:
        prev_t[1:, 0], prev_t[1:, 1] = t0[:-1, 10], t1[:-1, 10]
        prev_p[1:] = pipe[:-1, 9]
        if reset_every:
            prev_t[::reset_every] = 0
            prev_p[::reset_every] = 0
    cur_t = np.stack([t0[:, 0], t1[:, 0]], axis=1)
    out[:, 0] = _HW8[prev_t ^ cur_t].sum(axis=(1, 2))
    prev_t = cur_t
    for r in range(1, 11):
        base = CYCLES_PER_ROUND * (r - 1)
        for k, L in enumerate(LAYERS):
            sl = LAYER_SLOTS[L]
            out[:, base + 1 + k] = _HW8[prev_p[:, :, sl] ^ pipe[:, r - 1][:, :, sl]].sum(axis=(1, 2))
            prev_p[:, :, sl] = pipe[:, r - 1][:, :, sl]
        cur_t = np.stack([t0[:, r], t1[:, r]], axis=1)
        out[:, base + 6] = _HW8[prev_t ^ cur_t].sum(axis=(1, 2))
        prev_t = cur_t
    return out


# --------------------------------------------------------------------------
# exchange with tb/tb_trace_dump_v3.vhd
def round_hex(rnd_round: np.ndarray) -> str:
    """(16, 9) nibbles -> the 144 hex digits of rnd_round(575:0): S-box 0
    first, and in each 36-bit field nibble 8 first (nibble k = bits 4k+3..4k)."""
    return "".join("%x" % int(rnd_round[j, k]) for j in range(16) for k in range(8, -1, -1))


def write_inputs(path, key: bytes, plaintexts, masks, rnd_rounds) -> None:
    with open(path, "w", encoding="ascii") as f:
        f.write(bytes(key).hex() + "\n")
        for p, m, r in zip(plaintexts, masks, rnd_rounds):
            f.write(" ".join([bytes(p).hex(), bytes(m).hex()]
                             + [round_hex(r[i]) for i in range(10)]) + "\n")


PIPE_HEX = 16 * len(PIPE_ORDER)                              # 480 hex digits per edge


def read_dump(path) -> dict:
    """Plaintexts, ciphertexts (N, 16); t0, t1 (N, 61, 16); pipe (N, 61, 16, 30)."""
    pts, cts, t0, t1, pipe = [], [], [], [], []
    with open(path, encoding="ascii") as f:
        for line in f:
            fields = line.split()
            if len(fields) != 2 + 3 * CYCLES_PER_BLOCK:
                raise ValueError(f"dump line with {len(fields)} fields, "
                                 f"expected {2 + 3 * CYCLES_PER_BLOCK}")
            pts.append(list(bytes.fromhex(fields[0])))
            cts.append(list(bytes.fromhex(fields[1])))
            e = fields[2:]
            t0.append([list(bytes.fromhex(x)) for x in e[0::3]])
            t1.append([list(bytes.fromhex(x)) for x in e[1::3]])
            pipe.append([[int(ch, 16) for ch in x] for x in e[2::3]])
    p = np.array(pipe, dtype=np.uint8).reshape(len(pipe), CYCLES_PER_BLOCK, 16, len(PIPE_ORDER))
    return {"plaintexts": np.array(pts, np.uint8), "ciphertexts": np.array(cts, np.uint8),
            "t0": np.array(t0, np.uint8), "t1": np.array(t1, np.uint8), "pipe": p}


def expected_per_edge(regs: dict, start_pipe=None) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """What the flip-flops hold after each of the 61 edges of a block (the
    pipeline banks start at start_pipe, zeros by default)."""
    t0, t1, pipe = regs["t0"], regs["t1"], regs["pipe"]
    n = len(t0)
    et0 = np.empty((n, CYCLES_PER_BLOCK, 16), np.uint8)
    et1 = np.empty_like(et0)
    ep = np.empty((n, CYCLES_PER_BLOCK, 16, len(PIPE_ORDER)), np.uint8)
    cur_p = np.zeros((n, 16, len(PIPE_ORDER)), np.uint8) if start_pipe is None else start_pipe.copy()
    et0[:, 0], et1[:, 0], ep[:, 0] = t0[:, 0], t1[:, 0], cur_p
    for r in range(1, 11):
        base = CYCLES_PER_ROUND * (r - 1)
        for k, L in enumerate(LAYERS):
            sl = LAYER_SLOTS[L]
            cur_p[:, :, sl] = pipe[:, r - 1][:, :, sl]
            e = base + 1 + k
            et0[:, e], et1[:, e], ep[:, e] = t0[:, r - 1], t1[:, r - 1], cur_p
        et0[:, base + 6], et1[:, base + 6], ep[:, base + 6] = t0[:, r], t1[:, r], cur_p
    return et0, et1, ep


def verify_dump(dump: dict, key: bytes, masks, rnd_rounds) -> None:
    """Every flip-flop of the hardware, after every edge, must match the model.
    Blocks follow each other without reset, so the pipeline of block b
    starts from the last values of block b - 1."""
    regs = core_registers(dump["plaintexts"], list(key), np.asarray(masks), np.asarray(rnd_rounds))
    start = np.zeros((len(dump["plaintexts"]), 16, len(PIPE_ORDER)), np.uint8)
    start[1:] = regs["pipe"][:-1, 9]
    exp = expected_per_edge(regs, start)
    for name, got, e in (("t0", dump["t0"], exp[0]), ("t1", dump["t1"], exp[1]),
                         ("pipe", dump["pipe"], exp[2])):
        bad = np.argwhere((got != e).reshape(len(got), CYCLES_PER_BLOCK, -1).any(axis=2))
        if len(bad):
            b, edge = bad[0]
            raise AssertionError(f"ECHEC {name}, block {b}, edge {edge}: obtenu "
                                 f"{got[b, edge].ravel()[:32].tolist()}, attendu "
                                 f"{e[b, edge].ravel()[:32].tolist()}")
    ct = ciphertexts(regs)
    if not np.array_equal(dump["ciphertexts"], ct):
        b = int(np.argwhere((dump["ciphertexts"] != ct).any(axis=1))[0, 0])
        raise AssertionError(f"ECHEC ciphertext, block {b}: obtenu "
                             f"{bytes(dump['ciphertexts'][b]).hex()}, attendu {bytes(ct[b]).hex()}")
