-- trichina_gf16.vhd
-- Masked multiplication in GF(2^4), Trichina style, purely combinational:
--
--   c0 = (((r xor a0*b0) xor a0*b1) xor a1*b0) xor a1*b1      c1 = r
--
-- Each partial sum is masked by the fresh nibble r, so every wire taken
-- alone is independent of a*b. The "keep" attribute stops Quartus from
-- merging the products and the partial sums into bigger LUTs: without it,
-- the synthesis could factor a0*b0 xor a0*b1 into a0*(b0 xor b1) = a0*b,
-- an unmasked value, and the design would leak even without glitches.
-- What keep cannot control is timing: if r settles after the products,
-- c0 shows a*b for a moment. That is the weakness milestone 7 measures.

library ieee;
use ieee.std_logic_1164.all;
use work.aes_masked_pkg.all;

entity trichina_gf16 is
  port (
    a0, a1, b0, b1 : in  nibble_t;
    r              : in  nibble_t;
    c0, c1         : out nibble_t);
end entity trichina_gf16;

architecture rtl of trichina_gf16 is
  signal ia0, ia1, ib0, ib1, ir : nibble_t;
  signal p00, p01, p10, p11     : nibble_t;
  signal s1, s2, s3             : nibble_t;
  attribute keep : boolean;
  attribute keep of ia0, ia1, ib0, ib1, ir : signal is true;
  attribute keep of p00, p01, p10, p11     : signal is true;
  attribute keep of s1, s2, s3             : signal is true;
begin
  ia0 <= a0;  ia1 <= a1;  ib0 <= b0;  ib1 <= b1;  ir <= r;
  p00 <= gf16_mul(ia0, ib0);
  p01 <= gf16_mul(ia0, ib1);
  p10 <= gf16_mul(ia1, ib0);
  p11 <= gf16_mul(ia1, ib1);
  s1  <= ir xor p00;
  s2  <= s1 xor p01;
  s3  <= s2 xor p10;
  c0  <= s3 xor p11;
  c1  <= ir;
end architecture rtl;
