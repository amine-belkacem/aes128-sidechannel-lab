-- aes128_core_v2.vhd
-- AES-128 with first-order Boolean masking (variant V2 of the project).
--
-- Same iterative structure as V0 (one round per cycle, 11 cycles per
-- block), but the state is held in two 128-bit share registers with
-- state = s0 xor s1. ShiftRows, MixColumns and AddRoundKey act on each
-- share separately (the round key goes into share 0); the 16 S-boxes are
-- masked_sbox instances.
--
-- Randomness:
--   rnd_mask  (128 bits) sampled with start: s0 <= pt xor key xor mask,
--             s1 <= mask.
--   rnd_round (384 bits) must be fresh in every round cycle. S-box j uses
--             bytes 3j .. 3j+2 of it (byte 0 = bits 383..376, the FIPS-197
--             order used everywhere in this project); in each byte the low
--             nibble comes first (see masked_sbox.vhd and sca/masking.py).
--
-- With fresh randomness every register value is uniformly distributed and
-- independent of the key, so the register-level leakage model of M2-M5
-- sees nothing at first order. The key schedule is NOT masked: with a
-- fixed key its values do not depend on the data, which is what a CPA
-- needs, but a profiled attack on the key schedule is out of scope.
--
-- The ciphertext port shows s0 xor s1 only after done (zero before), as
-- in V1. That XOR is the only place outside the Trichina gates where the
-- two shares meet, and its result is public anyway.

library ieee;
use ieee.std_logic_1164.all;
use work.aes_pkg.all;

entity aes128_core_v2 is
  port (
    clk        : in  std_logic;
    rst        : in  std_logic;                       -- synchronous, active high
    start      : in  std_logic;                       -- ignored while busy
    key        : in  std_logic_vector(127 downto 0);
    plaintext  : in  std_logic_vector(127 downto 0);
    rnd_mask   : in  std_logic_vector(127 downto 0);
    rnd_round  : in  std_logic_vector(383 downto 0);
    ciphertext : out std_logic_vector(127 downto 0);
    busy       : out std_logic;
    done       : out std_logic                        -- one-cycle pulse
  );
end entity aes128_core_v2;

architecture rtl of aes128_core_v2 is

  signal s0_reg, s1_reg : block_t;                    -- the two state shares
  signal key_reg        : block_t;
  signal round_reg      : natural range 1 to NUM_ROUNDS;
  signal busy_reg       : std_logic;
  signal done_reg       : std_logic;
  signal valid_reg      : std_logic;

  signal round_key_next : block_t;
  signal sb0, sb1       : block_t;                    -- S-box output shares
  signal s0_next        : block_t;
  signal s1_next        : block_t;

  function share_lin (s : block_t; is_final : boolean) return block_t is
  begin
    if is_final then
      return shift_rows(s);
    end if;
    return mix_columns(shift_rows(s));
  end function;

begin

  round_key_next <= next_round_key(key_reg, RCON(round_reg));

  sboxes : for j in 0 to BLOCK_BYTES - 1 generate
    -- byte 3j goes to rnd(7:0) of the S-box (nibbles r0, r1), byte 3j+1 to
    -- rnd(15:8) (r2, r3), byte 3j+2 to rnd(23:16) (r4, r5)
    sb : entity work.masked_sbox
      port map (x0  => s0_reg(j), x1 => s1_reg(j),
                rnd => rnd_round(367 - 24 * j downto 360 - 24 * j)
                       & rnd_round(375 - 24 * j downto 368 - 24 * j)
                       & rnd_round(383 - 24 * j downto 376 - 24 * j),
                y0  => sb0(j), y1 => sb1(j));
  end generate;

  s0_next <= add_round_key(share_lin(sb0, round_reg = NUM_ROUNDS), round_key_next);
  s1_next <= share_lin(sb1, round_reg = NUM_ROUNDS);

  process (clk)
  begin
    if rising_edge(clk) then
      done_reg <= '0';

      if rst = '1' then
        busy_reg  <= '0';
        valid_reg <= '0';
        round_reg <= 1;
        s0_reg    <= (others => (others => '0'));
        s1_reg    <= (others => (others => '0'));
        key_reg   <= (others => (others => '0'));

      elsif busy_reg = '0' then
        if start = '1' then
          s0_reg    <= add_round_key(add_round_key(to_block(plaintext), to_block(key)),
                                     to_block(rnd_mask));
          s1_reg    <= to_block(rnd_mask);
          key_reg   <= to_block(key);
          round_reg <= 1;
          busy_reg  <= '1';
          valid_reg <= '0';
        end if;

      else
        s0_reg  <= s0_next;
        s1_reg  <= s1_next;
        key_reg <= round_key_next;
        if round_reg = NUM_ROUNDS then
          busy_reg  <= '0';
          done_reg  <= '1';
          valid_reg <= '1';
          round_reg <= 1;
        else
          round_reg <= round_reg + 1;
        end if;
      end if;
    end if;
  end process;

  ciphertext <= to_word(add_round_key(s0_reg, s1_reg)) when valid_reg = '1'
                else (others => '0');
  busy       <= busy_reg;
  done       <= done_reg;

end architecture rtl;
