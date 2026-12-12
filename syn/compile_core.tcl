# compile_core.tcl -- create and compile one Quartus project for a core.
#
#   quartus_sh -t compile_core.tcl <top_entity> <seed> <rtl_dir> <sdc_file> [NAME=VALUE ...]
#
# Target: Cyclone IV E EP4CE115F29C7 (the DE2-115 device), Quartus Prime Lite.
# Every data port is a virtual pin, so the numbers describe the core alone
# and not the I/O placement. Called by syn/run_synthesis.py, once per seed.

package require ::quartus::project
package require ::quartus::flow

if {[llength $argv] < 4} {
    puts "usage: quartus_sh -t compile_core.tcl <top> <seed> <rtl_dir> <sdc_file> \[NAME=VALUE ...\]"
    exit 2
}
lassign $argv top seed rtl_dir sdc_file
set generics [lrange $argv 4 end]

project_new $top -overwrite

set_global_assignment -name FAMILY "Cyclone IV E"
set_global_assignment -name DEVICE EP4CE115F29C7
set_global_assignment -name TOP_LEVEL_ENTITY $top
set_global_assignment -name VHDL_INPUT_VERSION VHDL_2008
set_global_assignment -name SEED $seed
set_global_assignment -name SDC_FILE $sdc_file
set_global_assignment -name NUM_PARALLEL_PROCESSORS ALL

# package first, then the cores
set_global_assignment -name VHDL_FILE [file join $rtl_dir aes_pkg.vhd]
set_global_assignment -name VHDL_FILE [file join $rtl_dir ${top}.vhd]
# the masked designs also need their S-box and the field package:
# Trichina gates for V2 (and its single S-box), DOM for V3 (and its single S-box)
if {[lsearch {aes128_core_v2 masked_sbox_reg} $top] >= 0} {
    foreach f {aes_masked_pkg.vhd trichina_gf16.vhd masked_sbox.vhd} {
        set_global_assignment -name VHDL_FILE [file join $rtl_dir $f]
    }
}
if {[lsearch {aes128_core_v3 dom_sbox_reg} $top] >= 0} {
    foreach f {aes_masked_pkg.vhd dom_sbox.vhd} {
        set_global_assignment -name VHDL_FILE [file join $rtl_dir $f]
    }
}

# top-level generics, e.g. MAX_DUMMY=15 for the V1 core
foreach g $generics {
    lassign [split $g "="] name value
    set_parameter -name $name $value
}

# all ports except the clock become virtual pins (rnd ports exist from V1 on;
# an assignment to a missing port is only a warning)
foreach port {rst start key[*] plaintext[*] rnd[*] rnd_delay[*] rnd_mask[*] rnd_round[*] x0_in[*] x1_in[*] rnd_in[*] y0[*] y1[*] ciphertext[*] busy done} {
    set_instance_assignment -name VIRTUAL_PIN ON -to $port
}

if {[catch {execute_flow -compile} result]} {
    puts "ERROR: compilation failed for $top (seed $seed): $result"
    project_close
    exit 1
}
project_close
exit 0
