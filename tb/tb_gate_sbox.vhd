-- tb_gate_sbox.vhd
-- Drives the POST-FIT netlist of masked_sbox_reg (one masked S-box between
-- registers) in Questa.
--
-- Input file  (INPUT_FILE): line 1 is ignored (gate_sim.py writes the key
--   there), then one line per trace: x0 x1 (4 hex) and rnd (6 hex).
-- Output file (CT_FILE): y0 y1 (4 hex) per trace, checked by Python.
--
-- Each trace takes two clock cycles: the shares are set on a falling edge,
-- loaded by the next rising edge, the S-box settles during that cycle, and
-- the output register takes the result one cycle later (the inputs do not
-- change in between). The first load edge is at 5.5 periods, as in the
-- other gate-level benches. VHDL-93 for the Intel models.

library ieee;
use ieee.std_logic_1164.all;
use ieee.std_logic_textio.all;
use std.textio.all;

entity tb_gate_sbox is
  generic (
    INPUT_FILE    : string  := "gate_inputs.txt";
    CT_FILE       : string  := "gate_outputs.txt";
    CLK_PERIOD_PS : natural := 40_000);
end entity tb_gate_sbox;

architecture sim of tb_gate_sbox is

  constant CLK_PERIOD : time := CLK_PERIOD_PS * 1 ps;

  signal clk      : std_logic := '0';
  signal x0_in    : std_logic_vector(7 downto 0) := (others => '0');
  signal x1_in    : std_logic_vector(7 downto 0) := (others => '0');
  signal rnd_in   : std_logic_vector(23 downto 0) := (others => '0');
  signal y0, y1   : std_logic_vector(7 downto 0);
  signal sim_done : boolean := false;

begin

  clk <= not clk after CLK_PERIOD / 2 when not sim_done;

  dut : entity work.masked_sbox_reg
    port map (clk => clk, x0_in => x0_in, x1_in => x1_in, rnd_in => rnd_in,
              y0 => y0, y1 => y1);

  stimulus : process
    file     fin, fout : text;
    variable status    : file_open_status;
    variable lin, lout : line;
    variable good      : boolean;
    variable x         : std_logic_vector(15 downto 0);
    variable r         : std_logic_vector(23 downto 0);
    variable count     : natural := 0;
    variable first     : boolean := true;
  begin
    file_open(status, fin, INPUT_FILE, read_mode);
    assert status = open_ok report "ECHEC cannot open " & INPUT_FILE severity failure;
    file_open(status, fout, CT_FILE, write_mode);
    assert status = open_ok report "ECHEC cannot create " & CT_FILE severity failure;
    readline(fin, lin);                       -- key line, not used

    for i in 1 to 4 loop
      wait until falling_edge(clk);
    end loop;

    while not endfile(fin) loop
      readline(fin, lin);
      hread(lin, x, good);
      if good then hread(lin, r, good); end if;
      assert good report "ECHEC malformed input line" severity failure;

      wait until falling_edge(clk);           -- loaded by the next rising edge
      -- the output register now holds the result of the previous trace
      if not first then
        hwrite(lout, y0 & y1);
        writeline(fout, lout);
      end if;
      first := false;
      x0_in  <= x(15 downto 8);
      x1_in  <= x(7 downto 0);
      rnd_in <= r;
      wait until falling_edge(clk);           -- second cycle: output captured next edge
      count := count + 1;
    end loop;
    wait until falling_edge(clk);
    hwrite(lout, y0 & y1);
    writeline(fout, lout);

    file_close(fin);
    file_close(fout);
    report "tb_gate_sbox: " & natural'image(count) & " traces";
    sim_done <= true;
    wait;
  end process;

end architecture sim;
