-- tb_trace_dump.vhd
-- Runs the core on a list of plaintexts and records the content of the
-- 128-bit state register around every clock edge of each encryption. This
-- is the raw material of the register-level leakage model (model M1).
--
-- Input file  (INPUT_FILE):  line 1 = key, then one plaintext per line
-- Output file (DUMP_FILE):   one line per encryption, 13 hex words:
--     plaintext  r_before  r_0  r_1 ... r_10
--   r_before : register value just before the load edge (previous ciphertext,
--              or zero after reset)
--   r_0      : plaintext xor key, loaded on the first edge
--   r_k      : value after round k; r_10 is the ciphertext
-- The Hamming distance between two consecutive values is what the register
-- dissipates on that edge. The Python side (sca/leakage.py) computes it and
-- checks every recorded value against the reference model.
--
-- The ciphertext port is the state register itself, so recording the port is
-- recording the register, no hierarchical access needed.

library ieee;
use ieee.std_logic_1164.all;
use std.textio.all;
use std.env.all;
use work.tb_aes_util_pkg.all;

entity tb_trace_dump is
  generic (
    INPUT_FILE : string := "trace_inputs.txt";
    DUMP_FILE  : string := "trace_dump.txt");
end entity tb_trace_dump;

architecture sim of tb_trace_dump is

  constant RECORDED_EDGES : natural := 11;  -- load edge + 10 rounds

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
    file_open(status, fout, DUMP_FILE, write_mode);
    assert status = open_ok report "ECHEC cannot create " & DUMP_FILE severity failure;

    readline(fin, lin);
    hread(lin, k, good);
    assert good report "ECHEC first line must be the key" severity failure;
    key <= k;

    wait for 3 * CLK_PERIOD;
    wait until falling_edge(clk);
    rst <= '0';

    while not endfile(fin) loop
      readline(fin, lin);
      hread(lin, p, good);
      assert good report "ECHEC malformed plaintext line" severity failure;

      -- falling edge before the load edge: present the block, record r_before
      wait until falling_edge(clk);
      plaintext <= p;
      start     <= '1';
      hwrite(lout, p);
      write(lout, ' ');
      hwrite(lout, ciphertext);

      -- one falling edge after each of the 11 rising edges
      for edge in 1 to RECORDED_EDGES loop
        wait until falling_edge(clk);
        start <= '0';
        write(lout, ' ');
        hwrite(lout, ciphertext);
      end loop;
      assert done = '1'
        report "ECHEC done is not high after 11 edges" severity failure;
      writeline(fout, lout);
      count := count + 1;
    end loop;

    file_close(fin);
    file_close(fout);
    report "tb_trace_dump: " & natural'image(count) & " encryptions recorded";
    sim_done <= true;
    finish;
  end process;

end architecture sim;
