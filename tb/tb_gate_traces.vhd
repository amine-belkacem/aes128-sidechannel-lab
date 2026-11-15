-- tb_gate_traces.vhd
-- Drives the POST-FIT netlist of the V0 core (Quartus .vho + SDF, slow
-- corner) through a list of plaintexts, in Questa. The netlist has the same
-- entity name and ports as rtl/aes128_core.vhd, so this bench is compiled
-- in its own library with the netlist only.
--
-- Input file  (INPUT_FILE): line 1 = key, then one plaintext per line
-- Output file (CT_FILE):    one ciphertext per line, checked by Python
--
-- The power trace itself is not written here: the Questa script dumps
-- every net of the netlist to a VCD file, and sca/glitch_traces.py counts
-- the transitions (glitches included) in time windows. Each block starts on
-- a rising edge at a known time: block i loads on edge FIRST_EDGE + i *
-- CYCLES_PER_BLOCK, so the windows can be cut without reading the bench.
--
-- Written in VHDL-93 because the Intel cell models (VITAL) are compiled
-- with it, in GHDL and in Questa alike.
--
-- The clock is slower than Fmax on purpose (20 ns, Fmax is about 105 MHz):
-- every glitch has settled before the next edge, and one cycle is one
-- clean window.

library ieee;
use ieee.std_logic_1164.all;
use ieee.std_logic_textio.all;   -- hread / hwrite: the Intel VITAL models are VHDL-93
use std.textio.all;

entity tb_gate_traces is
  generic (
    INPUT_FILE       : string  := "gate_inputs.txt";
    CT_FILE          : string  := "gate_ciphertexts.txt";
    CLK_PERIOD_PS    : natural := 20_000;
    CYCLES_PER_BLOCK : natural := 12);   -- 11 busy cycles + 1 idle cycle with start
end entity tb_gate_traces;

architecture sim of tb_gate_traces is

  constant CLK_PERIOD : time := CLK_PERIOD_PS * 1 ps;

  signal clk        : std_logic := '0';
  signal rst        : std_logic := '1';
  signal start      : std_logic := '0';
  signal key        : std_logic_vector(127 downto 0) := (others => '0');
  signal plaintext  : std_logic_vector(127 downto 0) := (others => '0');
  signal ciphertext : std_logic_vector(127 downto 0);
  signal busy, done : std_logic;
  signal sim_done   : boolean := false;

begin

  clk <= not clk after CLK_PERIOD / 2 when not sim_done;

  dut : entity work.aes128_core
    port map (clk => clk, rst => rst, start => start, key => key,
              plaintext => plaintext, ciphertext => ciphertext,
              busy => busy, done => done);

  stimulus : process
    file     fin, fout : text;
    variable status    : file_open_status;
    variable lin, lout : line;
    variable good      : boolean;
    variable k, p      : std_logic_vector(127 downto 0);
    variable count     : natural := 0;
  begin
    file_open(status, fin, INPUT_FILE, read_mode);
    assert status = open_ok report "ECHEC cannot open " & INPUT_FILE severity failure;
    file_open(status, fout, CT_FILE, write_mode);
    assert status = open_ok report "ECHEC cannot create " & CT_FILE severity failure;

    readline(fin, lin);
    hread(lin, k, good);
    assert good report "ECHEC first line must be the key" severity failure;
    key <= k;

    -- reset during edges 1..4, released after the falling edge of cycle 4
    for i in 1 to 4 loop
      wait until falling_edge(clk);
    end loop;
    rst <= '0';

    while not endfile(fin) loop
      readline(fin, lin);
      hread(lin, p, good);
      assert good report "ECHEC malformed plaintext line" severity failure;

      wait until falling_edge(clk);          -- start sampled on the next rising edge
      plaintext <= p;
      start     <= '1';
      wait until falling_edge(clk);
      start <= '0';
      for i in 1 to CYCLES_PER_BLOCK - 2 loop
        wait until falling_edge(clk);
      end loop;
      assert done = '1' report "ECHEC done is not high after 11 edges" severity failure;
      hwrite(lout, ciphertext);
      writeline(fout, lout);
      count := count + 1;
    end loop;

    file_close(fin);
    file_close(fout);
    report "tb_gate_traces: " & natural'image(count) & " encryptions";
    sim_done <= true;
    wait;
  end process;

end architecture sim;
