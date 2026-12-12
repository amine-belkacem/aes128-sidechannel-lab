-- tb_trace_dump_v2.vhd
-- Register values of the V2 core (masked), edge by edge, read with VHDL-2008
-- external names.
--
-- Input file  (INPUT_FILE):  line 1 = key, then one line per block:
--     plaintext (32 hex)  mask (32 hex)  rnd_round of rounds 1..10 (10 x 96 hex)
-- Output file (DUMP_FILE):   one line per block:
--     plaintext  ciphertext  then, after each of the 11 edges (start edge
--     first), the two share registers s0 and s1 (32 hex each)
-- sca/masking.py recomputes every value; scripts/run_hdl_tests.py compares.

library ieee;
use ieee.std_logic_1164.all;
use std.textio.all;
use std.env.all;
use work.aes_pkg.all;
use work.tb_aes_util_pkg.all;

entity tb_trace_dump_v2 is
  generic (
    INPUT_FILE : string := "trace_inputs_v2.txt";
    DUMP_FILE  : string := "trace_dump_v2.txt");
end entity tb_trace_dump_v2;

architecture sim of tb_trace_dump_v2 is

  signal clk        : std_logic := '0';
  signal rst        : std_logic := '1';
  signal start      : std_logic := '0';
  signal key        : std_logic_vector(127 downto 0) := (others => '0');
  signal plaintext  : std_logic_vector(127 downto 0) := (others => '0');
  signal rnd_mask   : std_logic_vector(127 downto 0) := (others => '0');
  signal rnd_round  : std_logic_vector(383 downto 0) := (others => '0');
  signal ciphertext : std_logic_vector(127 downto 0);
  signal busy, done : std_logic;
  signal sim_done   : boolean := false;

  type rounds_t is array (1 to NUM_ROUNDS) of std_logic_vector(383 downto 0);

begin

  clk <= not clk after CLK_PERIOD / 2 when not sim_done;

  dut : entity work.aes128_core_v2
    port map (clk => clk, rst => rst, start => start, key => key,
              plaintext => plaintext, rnd_mask => rnd_mask, rnd_round => rnd_round,
              ciphertext => ciphertext, busy => busy, done => done);

  stimulus : process
    alias s0_r is <<signal .tb_trace_dump_v2.dut.s0_reg : block_t>>;
    alias s1_r is <<signal .tb_trace_dump_v2.dut.s1_reg : block_t>>;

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

      for edge in 0 to NUM_ROUNDS loop
        wait until falling_edge(clk);
        start <= '0';
        if edge < NUM_ROUNDS then
          rnd_round <= rr(edge + 1);        -- used by the next rising edge
        end if;
        write(lout, ' ');
        hwrite(lout, to_word(s0_r));
        write(lout, ' ');
        hwrite(lout, to_word(s1_r));
      end loop;
      assert done = '1' report "ECHEC done is not high after 11 edges" severity failure;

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
    report "tb_trace_dump_v2: " & natural'image(count) & " encryptions recorded";
    sim_done <= true;
    finish;
  end process;

end architecture sim;
