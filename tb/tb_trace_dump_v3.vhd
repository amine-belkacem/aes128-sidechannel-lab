-- tb_trace_dump_v3.vhd
-- Every data flip-flop of the V3 core (DOM), edge by edge, read with
-- VHDL-2008 external names.
--
-- Input file  (INPUT_FILE):  line 1 = key, then one line per block:
--     plaintext (32 hex)  mask (32 hex)  rnd_round of rounds 1..10 (10 x 144 hex)
-- Output file (DUMP_FILE):   one line per block:
--     plaintext  ciphertext  then, after each of the 61 edges (start edge
--     first): t0 (32 hex), t1 (32 hex), the five banks of the 16 S-boxes
--     (480 hex, S-box 0 first, PIPE_ORDER of sca/dom.py)
-- Blocks follow each other without reset. sca/dom.py recomputes every
-- value; scripts/run_hdl_tests.py compares.

library ieee;
use ieee.std_logic_1164.all;
use std.textio.all;
use std.env.all;
use work.aes_pkg.all;
use work.tb_aes_util_pkg.all;

entity tb_trace_dump_v3 is
  generic (
    INPUT_FILE : string := "trace_inputs_v3.txt";
    DUMP_FILE  : string := "trace_dump_v3.txt");
end entity tb_trace_dump_v3;

architecture sim of tb_trace_dump_v3 is

  constant EDGES : natural := 61;

  signal clk        : std_logic := '0';
  signal rst        : std_logic := '1';
  signal start      : std_logic := '0';
  signal key        : std_logic_vector(127 downto 0) := (others => '0');
  signal plaintext  : std_logic_vector(127 downto 0) := (others => '0');
  signal rnd_mask   : std_logic_vector(127 downto 0) := (others => '0');
  signal rnd_round  : std_logic_vector(575 downto 0) := (others => '0');
  signal ciphertext : std_logic_vector(127 downto 0);
  signal busy, done : std_logic;
  signal sim_done   : boolean := false;

  type rounds_t is array (1 to NUM_ROUNDS) of std_logic_vector(575 downto 0);

begin

  clk <= not clk after CLK_PERIOD / 2 when not sim_done;

  dut : entity work.aes128_core_v3
    port map (clk => clk, rst => rst, start => start, key => key,
              plaintext => plaintext, rnd_mask => rnd_mask, rnd_round => rnd_round,
              ciphertext => ciphertext, busy => busy, done => done);

  stimulus : process
    alias t0_r is <<signal .tb_trace_dump_v3.dut.t0_reg : block_t>>;
    alias t1_r is <<signal .tb_trace_dump_v3.dut.t1_reg : block_t>>;
    alias pipe is <<signal .tb_trace_dump_v3.dut.pipe_all : std_logic_vector(1919 downto 0)>>;

    file     fin, fout : text;
    variable status    : file_open_status;
    variable lin, lout, lpre : line;
    variable good      : boolean;
    variable k, p, m   : std_logic_vector(127 downto 0);
    variable rr        : rounds_t;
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
      if good then hread(lin, m, good); end if;
      for r in 1 to NUM_ROUNDS loop
        if good then hread(lin, rr(r), good); end if;
      end loop;
      assert good report "ECHEC malformed input line" severity failure;

      wait until falling_edge(clk);
      plaintext <= p;
      rnd_mask  <= m;
      start     <= '1';

      for edge in 0 to EDGES - 1 loop
        wait until falling_edge(clk);
        start <= '0';
        if edge mod 6 = 0 and edge < EDGES - 1 then
          rnd_round <= rr(edge / 6 + 1);    -- used by banks A..E of the next round
        end if;
        write(lout, ' ');
        hwrite(lout, to_word(t0_r));
        write(lout, ' ');
        hwrite(lout, to_word(t1_r));
        write(lout, ' ');
        hwrite(lout, pipe);
      end loop;
      assert done = '1' report "ECHEC done is not high after 61 edges" severity failure;

      hwrite(lpre, p);
      write(lpre, ' ');
      hwrite(lpre, ciphertext);
      write(lpre, lout.all);
      writeline(fout, lpre);
      deallocate(lout);
      count := count + 1;
    end loop;

    file_close(fin);
    file_close(fout);
    report "tb_trace_dump_v3: " & natural'image(count) & " encryptions recorded";
    sim_done <= true;
    finish;
  end process;

end architecture sim;
