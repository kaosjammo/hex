// IMAGE_LOAD_CONFIG_DIRECTORY64, followed by CHPE v2. LLD supplies the
// tables and counts for the final image, including the auxiliary IAT.
.section .rdata,"dr"
.p2align 3
.globl _load_config_used
_load_config_used:
    .long 0x138
    .zero 0xc8 - 4
    .quad __chpe_metadata
    .zero 0x138 - 0xd0

.globl __chpe_metadata
__chpe_metadata:
    .long 2
    .rva __hybrid_code_map
    .long __hybrid_code_map_count
    .rva __x64_code_ranges_to_entry_points
    .rva __arm64x_redirection_metadata
    .rva __os_arm64x_dispatch_call_no_redirect
    .rva __os_arm64x_dispatch_ret
    .rva __os_arm64x_check_call
    .rva __os_arm64x_check_icall
    .rva __os_arm64x_check_icall_cfg
    .rva __arm64x_native_entrypoint
    .rva __hybrid_auxiliary_iat
    .long __x64_code_ranges_to_entry_points_count
    .long __arm64x_redirection_metadata_count
    .rva __os_arm64x_get_x64_information
    .rva __os_arm64x_set_x64_information
    .rva __arm64x_extra_rfe_table
    .long __arm64x_extra_rfe_table_size
    .rva __os_arm64x_x64_jump
    .rva __hybrid_auxiliary_iat_copy
    .rva __hybrid_auxiliary_delayload_iat
    .rva __hybrid_auxiliary_delayload_iat_copy
    .long __hybrid_image_info_bitfield
    .zero 24

.section .00cfg,"dr"
.p2align 3
.macro slot name
.globl __os_arm64x_\name
__os_arm64x_\name:
    .quad 0
.endm
slot dispatch_call_no_redirect
slot dispatch_ret
.globl __os_arm64x_dispatch_call
__os_arm64x_dispatch_call:
slot check_call
slot check_icall
slot check_icall_cfg
slot get_x64_information
slot set_x64_information
slot x64_jump
