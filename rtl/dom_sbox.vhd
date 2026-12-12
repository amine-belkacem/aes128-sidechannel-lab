-- dom_sbox.vhd
-- AES S-box with domain-oriented masking (DOM, two shares), five banks of
-- flip-flops. Same computation as dom_sbox_graph() in sca/dom.py, which
-- also explains the three design rules this file follows.
--
-- Inputs t0, t1 are the shares of the S-box input in the composite-field
-- basis, straight from flip-flops (rule 3: no gate sees bits of both
-- shares through combinational logic). Every cross-domain product is
-- masked with a fresh nibble and registered before it meets its own
-- domain again. Bank X loads only when en(X) is high, so each flip-flop
-- changes once per S-box evaluation:
--
--   en(0) A: q_i = LAMBDA ah_i^2 + al_i^2 + ah_i al_i,  c0 = ah0 al1 + z0,
--            c1 = ah1 al0 + z0, ar_i = ah_i + ra, sr_i = ah_i + al_i + rs
--   en(1) B: d_i = q_i + c_i, e2_i = d_i^2, e4_i = d_i^4 + r1, e8_i = d_i^8 + r2
--   en(2) C: d^6 = d^2 * d^4      (inner g00, g11; cross g01, g10 with z2)
--   en(3) D: d^-1 = d^6 * d^8     (inner k00, k11; cross k01, k10 with z3)
--   en(4) E: high nibble ar * d^-1 (z4), low nibble sr * d^-1 (z5)
--
-- y0, y1 are combinational after bank E (AES basis, affine constant on y0).
-- rnd: nibble k = rnd(4k+3 downto 4k), k = 0 z0, 1 ra, 2 rs, 3 r1, 4 r2,
-- 5 z2, 6 z3, 7 z4, 8 z5. Only the nibbles of the bank being loaded matter.
-- pipe: all 30 nibbles of the five banks, for the register-dump test (the
-- order is PIPE_ORDER in sca/dom.py); synthesis drops it when unused.

library ieee;
use ieee.std_logic_1164.all;
use work.aes_masked_pkg.all;

entity dom_sbox is
  port (
    clk    : in  std_logic;
    en     : in  std_logic_vector(4 downto 0);
    t0, t1 : in  byte8_t;
    rnd    : in  std_logic_vector(35 downto 0);
    y0, y1 : out byte8_t;
    pipe   : out std_logic_vector(119 downto 0));
end entity dom_sbox;

architecture rtl of dom_sbox is
  -- random nibbles
  signal z0, ra, rs, r1, r2, z2, z3, z4, z5 : nibble_t;
  -- input nibbles
  signal ah0, al0, ah1, al1 : nibble_t;
  -- flip-flops (zero at power-up)
  signal q0, q1, c0, c1, ar0, ar1, sr0, sr1                  : nibble_t := (others => '0');
  signal e2_0, e2_1, e4_0, e4_1, e8_0, e8_1                  : nibble_t := (others => '0');
  signal g00, g01, g10, g11, k00, k01, k10, k11              : nibble_t := (others => '0');
  signal h00, h01, h10, h11, l00, l01, l10, l11              : nibble_t := (others => '0');
  -- combinational
  signal d0, d1, d6_0, d6_1, v0, v1                          : nibble_t;
  -- cross-domain products, kept as nodes of their own so that synthesis
  -- cannot merge them with the inner-domain logic before the flip-flop
  signal xa0, xa1, xc0, xc1, xd0, xd1, xh0, xh1, xl0, xl1    : nibble_t;
  attribute keep : boolean;
  attribute keep of xa0, xa1, xc0, xc1, xd0, xd1, xh0, xh1, xl0, xl1 : signal is true;
begin
  z0 <= rnd(3 downto 0);    ra <= rnd(7 downto 4);    rs <= rnd(11 downto 8);
  r1 <= rnd(15 downto 12);  r2 <= rnd(19 downto 16);  z2 <= rnd(23 downto 20);
  z3 <= rnd(27 downto 24);  z4 <= rnd(31 downto 28);  z5 <= rnd(35 downto 32);

  ah0 <= t0(7 downto 4);  al0 <= t0(3 downto 0);
  ah1 <= t1(7 downto 4);  al1 <= t1(3 downto 0);

  xa0 <= gf16_mul(ah0, al1);
  xa1 <= gf16_mul(ah1, al0);

  d0 <= q0 xor c0;
  d1 <= q1 xor c1;

  xc0 <= gf16_mul(e2_0, e4_1);
  xc1 <= gf16_mul(e2_1, e4_0);

  d6_0 <= g00 xor g01;
  d6_1 <= g11 xor g10;
  xd0  <= gf16_mul(d6_0, e8_1);
  xd1  <= gf16_mul(d6_1, e8_0);

  v0  <= k00 xor k01;                       -- share 0 of d^-1
  v1  <= k11 xor k10;                       -- share 1 of d^-1
  xh0 <= gf16_mul(ar0, v1);
  xh1 <= gf16_mul(ar1, v0);
  xl0 <= gf16_mul(sr0, v1);
  xl1 <= gf16_mul(sr1, v0);

  process (clk)
  begin
    if rising_edge(clk) then
      if en(0) = '1' then                   -- A: ah * al, refreshed copies
        q0  <= gf16_mul(LAMBDA, gf16_sq(ah0)) xor gf16_sq(al0) xor gf16_mul(ah0, al0);
        q1  <= gf16_mul(LAMBDA, gf16_sq(ah1)) xor gf16_sq(al1) xor gf16_mul(ah1, al1);
        c0  <= xa0 xor z0;
        c1  <= xa1 xor z0;
        ar0 <= ah0 xor ra;
        ar1 <= ah1 xor ra;
        sr0 <= ah0 xor al0 xor rs;
        sr1 <= ah1 xor al1 xor rs;
      end if;
      if en(1) = '1' then                   -- B: integrate d, powers, refresh
        e2_0 <= gf16_sq(d0);
        e2_1 <= gf16_sq(d1);
        e4_0 <= gf16_sq(gf16_sq(d0)) xor r1;
        e4_1 <= gf16_sq(gf16_sq(d1)) xor r1;
        e8_0 <= gf16_sq(gf16_sq(gf16_sq(d0))) xor r2;
        e8_1 <= gf16_sq(gf16_sq(gf16_sq(d1))) xor r2;
      end if;
      if en(2) = '1' then                   -- C: d^6
        g00 <= gf16_mul(e2_0, e4_0);
        g11 <= gf16_mul(e2_1, e4_1);
        g01 <= xc0 xor z2;
        g10 <= xc1 xor z2;
      end if;
      if en(3) = '1' then                   -- D: d^-1
        k00 <= gf16_mul(d6_0, e8_0);
        k11 <= gf16_mul(d6_1, e8_1);
        k01 <= xd0 xor z3;
        k10 <= xd1 xor z3;
      end if;
      if en(4) = '1' then                   -- E: the two nibbles of the inverse
        h00 <= gf16_mul(ar0, v0);
        h11 <= gf16_mul(ar1, v1);
        h01 <= xh0 xor z4;
        h10 <= xh1 xor z4;
        l00 <= gf16_mul(sr0, v0);
        l11 <= gf16_mul(sr1, v1);
        l01 <= xl0 xor z5;
        l10 <= xl1 xor z5;
      end if;
    end if;
  end process;

  y0 <= lin_map(OUT_MAP, (h00 xor h01) & (l00 xor l01)) xor AFFINE_C;
  y1 <= lin_map(OUT_MAP, (h11 xor h10) & (l11 xor l10));

  pipe <= q0 & q1 & c0 & c1 & ar0 & ar1 & sr0 & sr1
          & e2_0 & e2_1 & e4_0 & e4_1 & e8_0 & e8_1
          & g00 & g01 & g10 & g11 & k00 & k01 & k10 & k11
          & h00 & h01 & h10 & h11 & l00 & l01 & l10 & l11;
end architecture rtl;
