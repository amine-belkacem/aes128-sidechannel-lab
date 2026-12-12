# export_netlist.tcl -- compile one core and write its post-fit simulation
# netlist (VHDL) and timing annotation (SDF) for Questa.
#
#   quartus_sh -t export_netlist.tcl <top_entity> <seed> <rtl_dir> <sdc_file> [NAME=VALUE ...]
#
# Same device, settings and virtual pins as compile_core.tcl, so the netlist
# is the circuit whose area and Fmax are reported. The EDA netlist writer
# puts <top>.vho and <top>_vhd.sdo (slow 1200 mV 85 C corner) in
# simulation/questa/. Called by scripts/gate_sim.py.

package require ::quartus::project
package require ::quartus::flow

if {[llength $argv] < 4} {
    puts "usage: quartus_sh -t export_netlist.tcl <top> <seed> <rtl_dir> <sdc_file> \[NAME=VALUE ...\]"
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

foreach g $generics {
    lassign [split $g "="] name value
    set_parameter -name $name $value
}
foreach port {rst start key[*] plaintext[*] rnd[*] rnd_delay[*] rnd_mask[*] rnd_round[*] x0_in[*] x1_in[*] rnd_in[*] y0[*] y1[*] ciphertext[*] busy done} {
    set_instance_assignment -name VIRTUAL_PIN ON -to $port
}

# gate-level timing simulation output
set_global_assignment -name EDA_SIMULATION_TOOL "Questa Altera FPGA (VHDL)"
set_global_assignment -name EDA_OUTPUT_DATA_FORMAT VHDL -section_id eda_simulation
set_global_assignment -name EDA_TIME_SCALE "1 ps" -section_id eda_simulation
set_global_assignment -name EDA_GENERATE_FUNCTIONAL_NETLIST OFF -section_id eda_simulation

if {[catch {execute_flow -compile} result]} {
    puts "ERROR: compilation failed for $top (seed $seed): $result"
    project_close
    exit 1
}
if {[catch {execute_module -tool eda} result]} {
    puts "ERROR: netlist writer failed for $top: $result"
    project_close
    exit 1
}
project_close
exit 0
