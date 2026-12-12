-- tb_gate_dom_sbox.vhd
-- Drives the POST-FIT netlist of dom_sbox_reg (one DOM S-box between
-- registers) in Questa. Same files as tb_gate_sbox.vhd (milestone 7):
--
-- Input file  (INPUT_FILE): line 1 is ignored (gate_sim.py writes the key
--   there), then one line per trace: x0 x1 (4 hex) and rnd (9 hex).
-- Output file (CT_FILE): y0 y1 (4 hex) per trace, checked by Python.
--
-- Each trace takes 7 clock cycles (see dom_sbox_reg.vhd). rst is released
-- and the first shares are set on the 5th falling edge, so the first
-- phase-0 edge is at 5.5 periods, as in the other gate-level benches.
-- VHDL-93 for the Intel models.

library ieee;
use ieee.std_logic_1164.all;
use ieee.std_logic_textio.all;
use std.textio.all;

entity tb_gate_dom_sbox is
  generic (
    INPUT_FILE    : string  := "gate_inputs.txt";
    CT_FILE       : string  := "gate_outputs.txt";
    CLK_PERIOD_PS : natural := 40_000);
end entity tb_gate_dom_sbox;

architecture sim of tb_gate_dom_sbox is

  constant CLK_PERIOD : time    := CLK_PERIOD_PS * 1 ps;
  constant CYCLES     : natural := 7;

  signal clk      : std_logic := '0';
  signal rst      : std_logic := '1';
  signal x0_in    : std_logic_vector(7 downto 0) := (others => '0');
  signal x1_in    : std_logic_vector(7 downto 0) := (others => '0');
  signal rnd_in   : std_logic_vector(35 downto 0) := (others => '0');
  signal y0, y1   : std_logic_vector(7 downto 0);
  signal sim_done : boolean := false;

begin

  clk <= not clk after CLK_PERIOD / 2 when not sim_done;

  dut : entity work.dom_sbox_reg
    port map (clk => clk, rst => rst, x0_in => x0_in, x1_in => x1_in, rnd_in => rnd_in,
              y0 => y0, y1 => y1);

  stimulus : process
    file     fin, fout : text;
    variable status    : file_open_status;
    variable lin, lout : line;
    variable good      : boolean;
    variable x         : std_logic_vector(15 downto 0);
    variable r         : std_logic_vector(35 downto 0);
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

      wait until falling_edge(clk);           -- the next rising edge is phase 0
      -- the output register now holds the result of the previous trace
      if not first then
        hwrite(lout, y0 & y1);
        writeline(fout, lout);
      end if;
      first  := false;
      rst    <= '0';
      x0_in  <= x(15 downto 8);
      x1_in  <= x(7 downto 0);
      rnd_in <= r;
      for i in 2 to CYCLES loop               -- phases 1..6
        wait until falling_edge(clk);
      end loop;
      count := count + 1;
    end loop;
    wait until falling_edge(clk);
    hwrite(lout, y0 & y1);
    writeline(fout, lout);

    file_close(fin);
    file_close(fout);
    report "tb_gate_dom_sbox: " & natural'image(count) & " traces";
    sim_done <= true;
    wait;
  end process;

end architecture sim;
