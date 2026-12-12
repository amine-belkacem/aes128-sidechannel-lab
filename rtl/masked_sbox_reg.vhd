-- masked_sbox_reg.vhd
-- One masked S-box (masked_sbox.vhd) between an input and an output
-- register: the evaluation target of milestone 7 at gate level.
--
-- The full V2 core produces about 112 000 LUT toggles per clock cycle in
-- the timing simulation, 132 s of Questa per block, which caps it at a few
-- hundred traces. One S-box is 1/16 of the round logic: the same gadget,
-- placed and routed by Quartus, simulated with its own SDF delays, at a
-- cost that allows tens of thousands of traces.
--
-- The shares are made outside the chip (by the bench), so no unmasked
-- value ever crosses the ports: x0_in = x xor m, x1_in = m.

library ieee;
use ieee.std_logic_1164.all;
use work.aes_masked_pkg.all;

entity masked_sbox_reg is
  port (
    clk    : in  std_logic;
    x0_in  : in  byte8_t;
    x1_in  : in  byte8_t;
    rnd_in : in  std_logic_vector(23 downto 0);
    y0     : out byte8_t;
    y1     : out byte8_t);
end entity masked_sbox_reg;

architecture rtl of masked_sbox_reg is
  signal x0_r, x1_r : byte8_t;
  signal rnd_r      : std_logic_vector(23 downto 0);
  signal s0, s1     : byte8_t;
begin
  sb : entity work.masked_sbox
    port map (x0 => x0_r, x1 => x1_r, rnd => rnd_r, y0 => s0, y1 => s1);

  process (clk)
  begin
    if rising_edge(clk) then
      x0_r  <= x0_in;
      x1_r  <= x1_in;
      rnd_r <= rnd_in;
      y0    <= s0;
      y1    <= s1;
    end if;
  end process;
end architecture rtl;
