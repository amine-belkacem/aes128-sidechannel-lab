-- aes128_core_v1.vhd
-- AES-128 with random dummy rounds (variant V1 of the project, hiding).
--
-- Same round datapath as V0 (one round per cycle, key schedule on the fly),
-- shared between the real encryption and dummy rounds that run on a second
-- pair of registers filled with random data. Every block takes the same
-- number of cycles; only the position of the real computation moves:
--
--   start edge   : plaintext and key are latched, the dummy registers are
--                  loaded with 256 random bits, delta is drawn in 0..D
--   delta slots  : dummy rounds
--   1 slot       : load, state <= plaintext xor key (the key whitening)
--   10 slots     : rounds 1..10
--   D - delta    : dummy rounds
--   => D + 11 slots after the start edge, D + 12 cycles per block.
--
-- Why this placement (a random start, not dummies sprinkled one by one):
-- scripts/m5_dummy_rounds.py computes the exact distribution of the slot
-- of the attacked round for three placements. A fair coin per slot spends
-- the dummies early and leaves round 10 at the end most of the time; a
-- uniform interleaving still piles round 10 towards the end, because it
-- is the last of ten random positions. A random start spreads every round,
-- and the load edge too, uniformly over D + 1 slots.
--
-- Flip profile: every slot must flip two 128-bit registers, or a single
-- trace shows where the real computation sits and the attacker realigns.
--   dummy round : dstate_reg + dkey_reg
--   load slot   : state_reg  + dkey_reg   (the dummy key keeps running)
--   real round  : state_reg  + key_reg
-- My first version did not update dkey_reg in the load slot: the register
-- dump showed about 64 flips there against about 128 everywhere else, a
-- marker for delta visible in one trace.
--
-- Randomness comes from the rnd and rnd_delay ports (a TRNG or PRNG
-- outside the core, not counted in the area). D + 1 must be a power of two
-- so that rnd_delay mod (D + 1) is uniform.
--
-- The ciphertext port is zero until done, so the bus does not reveal when
-- round 10 really happened.

library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;
use work.aes_pkg.all;

entity aes128_core_v1 is
  generic (
    MAX_DUMMY : natural := 15);                     -- D, with D + 1 a power of two
  port (
    clk        : in  std_logic;
    rst        : in  std_logic;                     -- synchronous, active high
    start      : in  std_logic;                     -- ignored while busy
    key        : in  std_logic_vector(127 downto 0);
    plaintext  : in  std_logic_vector(127 downto 0);
    rnd        : in  std_logic_vector(255 downto 0);  -- fresh random bits, sampled with start
    rnd_delay  : in  std_logic_vector(7 downto 0);    -- fresh random bits, sampled with start
    ciphertext : out std_logic_vector(127 downto 0);
    busy       : out std_logic;
    done       : out std_logic                      -- one-cycle pulse
  );
end entity aes128_core_v1;

architecture rtl of aes128_core_v1 is

  function is_power_of_two (n : positive) return boolean is
    variable v : natural := n;
  begin
    while v mod 2 = 0 loop
      v := v / 2;
    end loop;
    return v = 1;
  end function;

  type phase_t is (IDLE, PRE, ROUNDS, POST);

  signal phase      : phase_t;
  signal cnt        : natural range 0 to MAX_DUMMY;   -- dummy rounds left in PRE / POST
  signal post_reg   : natural range 0 to MAX_DUMMY;   -- D - delta
  signal round_reg  : natural range 1 to NUM_ROUNDS;

  signal pt_reg     : block_t;
  signal state_reg  : block_t;
  signal key_reg    : block_t;
  signal dstate_reg : block_t;                       -- dummy state
  signal dkey_reg   : block_t;                       -- dummy round key
  signal done_reg   : std_logic;
  signal valid_reg  : std_logic;

  -- shared datapath: one round, one key-schedule step
  signal is_dummy   : boolean;
  signal ks_in      : block_t;
  signal ks_out     : block_t;
  signal round_in   : block_t;
  signal round_out  : block_t;

begin

  assert is_power_of_two(MAX_DUMMY + 1)
    report "MAX_DUMMY + 1 must be a power of two" severity failure;
  assert MAX_DUMMY <= 255
    report "MAX_DUMMY must fit the 8-bit rnd_delay port" severity failure;

  is_dummy  <= phase /= ROUNDS;
  ks_in     <= dkey_reg   when is_dummy else key_reg;
  round_in  <= dstate_reg when is_dummy else state_reg;
  ks_out    <= next_round_key(ks_in, RCON(round_reg));
  round_out <= aes_round(round_in, ks_out, (not is_dummy) and round_reg = NUM_ROUNDS);

  process (clk)
    variable delta : natural range 0 to MAX_DUMMY;
  begin
    if rising_edge(clk) then
      done_reg <= '0';

      if rst = '1' then
        phase      <= IDLE;
        cnt        <= 0;
        post_reg   <= 0;
        round_reg  <= 1;
        valid_reg  <= '0';
        pt_reg     <= (others => (others => '0'));
        state_reg  <= (others => (others => '0'));
        key_reg    <= (others => (others => '0'));
        dstate_reg <= (others => (others => '0'));
        dkey_reg   <= (others => (others => '0'));

      else
        case phase is
          when IDLE =>
            if start = '1' then
              delta      := to_integer(unsigned(rnd_delay)) mod (MAX_DUMMY + 1);
              pt_reg     <= to_block(plaintext);
              key_reg    <= to_block(key);
              dstate_reg <= to_block(rnd(255 downto 128));
              dkey_reg   <= to_block(rnd(127 downto 0));
              cnt        <= delta;
              post_reg   <= MAX_DUMMY - delta;
              round_reg  <= 1;
              valid_reg  <= '0';
              phase      <= PRE;
            end if;

          when PRE =>
            if cnt = 0 then                           -- the load slot
              state_reg <= add_round_key(pt_reg, key_reg);
              dkey_reg  <= ks_out;                    -- see "flip profile" above
              phase     <= ROUNDS;
            else                                      -- a dummy round
              dstate_reg <= round_out;
              dkey_reg   <= ks_out;
              cnt        <= cnt - 1;
            end if;

          when ROUNDS =>
            state_reg <= round_out;
            key_reg   <= ks_out;
            if round_reg = NUM_ROUNDS then
              round_reg <= 1;
              if post_reg = 0 then
                phase     <= IDLE;
                done_reg  <= '1';
                valid_reg <= '1';
              else
                cnt   <= post_reg;
                phase <= POST;
              end if;
            else
              round_reg <= round_reg + 1;
            end if;

          when POST =>
            dstate_reg <= round_out;
            dkey_reg   <= ks_out;
            if cnt = 1 then
              phase     <= IDLE;
              done_reg  <= '1';
              valid_reg <= '1';
            end if;
            cnt <= cnt - 1;
        end case;
      end if;
    end if;
  end process;

  ciphertext <= to_word(state_reg) when valid_reg = '1' else (others => '0');
  busy       <= '0' when phase = IDLE else '1';
  done       <= done_reg;

end architecture rtl;
