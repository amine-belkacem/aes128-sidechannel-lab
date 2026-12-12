-- masked_sbox.vhd
-- First-order masked AES S-box in GF((2^4)^2), five Trichina gates.
-- Same computation as masked_sbox_wires() in sca/masking.py.
--
--   rnd(3:0)   r0  ah * al
--   rnd(7:4)   r1  refresh of d^4
--   rnd(11:8)  r2  d^2 * d^4   = d^6
--   rnd(15:12) r3  d^6 * d^8   = d^-1
--   rnd(19:16) r4  ah * d^-1          (high nibble of the inverse)
--   rnd(23:20) r5  (ah + al) * d^-1   (low nibble)
--
-- Everything outside the Trichina gates handles one share at a time.

library ieee;
use ieee.std_logic_1164.all;
use work.aes_masked_pkg.all;

entity masked_sbox is
  port (
    x0, x1 : in  byte8_t;
    rnd    : in  std_logic_vector(23 downto 0);
    y0, y1 : out byte8_t);
end entity masked_sbox;

architecture rtl of masked_sbox is
  signal t0, t1                 : byte8_t;
  signal ah0, al0, ah1, al1     : nibble_t;
  signal m1_0, m1_1             : nibble_t;
  signal d0, d1                 : nibble_t;
  signal e2_0, e2_1, e4_0, e4_1 : nibble_t;
  signal e8_0, e8_1             : nibble_t;
  signal m2_0, m2_1             : nibble_t;
  signal i0, i1                 : nibble_t;      -- shares of d^-1
  signal s0, s1                 : nibble_t;      -- shares of ah + al
  signal h0, h1, l0, l1         : nibble_t;
begin
  t0  <= lin_map(TO_TOWER, x0);
  t1  <= lin_map(TO_TOWER, x1);
  ah0 <= t0(7 downto 4);  al0 <= t0(3 downto 0);
  ah1 <= t1(7 downto 4);  al1 <= t1(3 downto 0);

  g1 : entity work.trichina_gf16
    port map (a0 => ah0, a1 => ah1, b0 => al0, b1 => al1, r => rnd(3 downto 0),
              c0 => m1_0, c1 => m1_1);

  d0 <= gf16_mul(LAMBDA, gf16_sq(ah0)) xor gf16_sq(al0) xor m1_0;
  d1 <= gf16_mul(LAMBDA, gf16_sq(ah1)) xor gf16_sq(al1) xor m1_1;

  e2_0 <= gf16_sq(d0);
  e2_1 <= gf16_sq(d1);
  e4_0 <= gf16_sq(gf16_sq(d0)) xor rnd(7 downto 4);
  e4_1 <= gf16_sq(gf16_sq(d1)) xor rnd(7 downto 4);
  e8_0 <= gf16_sq(gf16_sq(gf16_sq(d0)));
  e8_1 <= gf16_sq(gf16_sq(gf16_sq(d1)));

  g2 : entity work.trichina_gf16
    port map (a0 => e2_0, a1 => e2_1, b0 => e4_0, b1 => e4_1, r => rnd(11 downto 8),
              c0 => m2_0, c1 => m2_1);
  g3 : entity work.trichina_gf16
    port map (a0 => m2_0, a1 => m2_1, b0 => e8_0, b1 => e8_1, r => rnd(15 downto 12),
              c0 => i0, c1 => i1);

  s0 <= ah0 xor al0;
  s1 <= ah1 xor al1;
  g4 : entity work.trichina_gf16
    port map (a0 => ah0, a1 => ah1, b0 => i0, b1 => i1, r => rnd(19 downto 16),
              c0 => h0, c1 => h1);
  g5 : entity work.trichina_gf16
    port map (a0 => s0, a1 => s1, b0 => i0, b1 => i1, r => rnd(23 downto 20),
              c0 => l0, c1 => l1);

  y0 <= lin_map(OUT_MAP, h0 & l0) xor AFFINE_C;
  y1 <= lin_map(OUT_MAP, h1 & l1);
end architecture rtl;
