.intel_syntax noprefix
.text
.global mv2_defaults
mv2_defaults:
    endbr64
    pushfq
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    sub rsp, 16
    lea r10, [rsp + 96]
    mov rax, [r10]
    cmp rax, 8190
    ja fallback
    lea r11, [r10 + rax*8 + 16]
    lea r8, [r10 + 65536]
environment:
    cmp r11, r8
    jae fallback
    cmp qword ptr [r11], 0
    je auxiliary
    add r11, 8
    jmp environment
auxiliary:
    add r11, 8
aux_loop:
    cmp r11, r8
    jae fallback
    cmp qword ptr [r11], 0
    je tail_found
    add r11, 16
    jmp aux_loop
tail_found:
    add r11, 16
    mov rdx, r11
    sub r11, r10
    .byte 0x49, 0x81, 0xc3
    .long 0x11223344 /* N*8 + alignment slop */
    and r11, -16
    sub rsp, r11
    mov [r10 - 96], rsp
    cld
    mov rdi, rsp
    mov rax, [r10]
    .byte 0x48, 0x05
    .long 0x22334455 /* Number of defaults added to argc */
    stosq
    mov rax, [r10 + 8]
    stosq
    lea r9, [rip + flag_offsets]
    .byte 0xb9
    .long 0x33445566 /* Number of relative flag-string pointers */
flags_loop:
    movsxd rax, dword ptr [r9]
    add rax, r9
    stosq
    add r9, 4
    dec ecx
    jne flags_loop
    lea rsi, [r10 + 16]
    mov rcx, rdx
    sub rcx, rsi
    shr rcx, 3
    rep movsq
    /* Leave the dynamic loader's original argc/argv/envp/auxv untouched. */
    lea rsp, [r10 - 80]
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    popfq
    mov rsp, [rsp - 96]
    .byte 0xe9
    .long 0x44556677 /* Original entry, rel32 */
fallback:
    lea rsp, [r10 - 80]
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    popfq
    .byte 0xe9
    .long 0x55667788 /* Original entry, rel32 */
flag_offsets:
    .byte 0
