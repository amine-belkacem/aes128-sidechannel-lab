-- dom_sbox_reg.vhd
-- One DOM S-box (dom_sbox.vhd) between input and output registers: the
-- gate-level evaluation target of milestone 8, built like masked_sbox_reg
-- of milestone 7 so that the two S-boxes are compared on the same bench.
--
-- A trace takes 7 clock cycles, counted by phase (0..6) from the release
-- of rst:
--   phase 0  the input shares, mapped to the composite field share by
--            share, and the 36 random bits are loaded (x0_in = x xor m,
--            x1_in = m: the bench makes the shares, no unmasked value
--            crosses the ports)
--   phase 1..5  banks A..E of the S-box
--   phase 6  the output register takes y0, y1
-- The bench changes the inputs once per trace, before phase 0.

library ieee;
use ieee.std_logic_1164.all;
use work.aes_masked_pkg.all;

entity dom_sbox_reg is
  port (
    clk    : in  std_logic;
    rst    : in  std_logic;                         -- synchronous, active high
    x0_in  : in  byte8_t;
    x1_in  : in  byte8_t;
    rnd_in : in  std_logic_vector(35 downto 0);
    y0     : out byte8_t;
    y1     : out byte8_t);
end entity dom_sbox_reg;

architecture rtl of dom_sbox_reg is
  signal phase      : natural range 0 to 6 := 0;
  signal t0_r, t1_r : byte8_t := (others => '0');
  signal rnd_r      : std_logic_vector(35 downto 0) := (others => '0');
  signal en         : std_logic_vector(4 downto 0);
  signal s0, s1     : byte8_t;
begin
  enables : for k in 0 to 4 generate
    en(k) <= '1' when phase = k + 1 else '0';
  end generate;

  sb : entity work.dom_sbox
    port map (clk => clk, en => en, t0 => t0_r, t1 => t1_r, rnd => rnd_r,
              y0 => s0, y1 => s1, pipe => open);

  process (clk)
  begin
    if rising_edge(clk) then
      if rst = '1' then
        phase <= 0;
      else
        if phase = 0 then
          t0_r  <= lin_map(TO_TOWER, x0_in);
          t1_r  <= lin_map(TO_TOWER, x1_in);
          rnd_r <= rnd_in;
        end if;
        if phase = 6 then
          y0    <= s0;
          y1    <= s1;
          phase <= 0;
        else
          phase <= phase + 1;
        end if;
      end if;
    end if;
  end process;
end architecture rtl;
