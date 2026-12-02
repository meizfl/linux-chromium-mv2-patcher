.intel_syntax noprefix
.text
.global mv2_defaults
mv2_defaults:
    endbr64
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32
    .byte 0xff, 0x15
    .long 0x11223344  /* original GetCommandLineW IAT slot, RIP relative */
    mov r12, rax
    .byte 0x4c, 0x8d, 0x2d
    .long 0x22334455  /* private RW state section, RIP relative */
try_lock:
    mov eax, [r13]
    cmp eax, 2
    je ready
    cmp eax, 3
    je fallback
    test eax, eax
    jne spin
    mov edx, 1
    lock cmpxchg [r13], edx
    jne try_lock
    /* Bound the original command line before copying to a private 64-KiB buffer. */
    xor ecx, ecx
length_loop:
    cmp ecx, 32767
    jae overflow
    cmp word ptr [r12 + rcx*2], 0
    je length_done
    inc ecx
    jmp length_loop
length_done:
    .byte 0x81, 0xc1
    .long 0x33445566  /* number of UTF-16 flag characters plus two spaces and NUL */
    cmp ecx, 32768
    ja overflow
    mov r14, r12
    xor edx, edx
    /* argv[0] may be quoted; insert defaults after the complete executable token. */
exe_loop:
    movzx eax, word ptr [r14]
    test ax, ax
    je exe_done
    cmp ax, 34
    jne exe_not_quote
    xor edx, 1
    jmp exe_next
exe_not_quote:
    test edx, edx
    jne exe_next
    cmp ax, 32
    je exe_done
    cmp ax, 9
    je exe_done
exe_next:
    add r14, 2
    jmp exe_loop
exe_done:
    lea rdi, [r13 + 8]
    mov rsi, r12
prefix_loop:
    cmp rsi, r14
    je prefix_done
    mov ax, [rsi]
    mov [rdi], ax
    add rsi, 2
    add rdi, 2
    jmp prefix_loop
prefix_done:
    mov word ptr [rdi], 32
    add rdi, 2
    lea rsi, [rip + flag_text]
flags_loop:
    mov ax, [rsi]
    test ax, ax
    je flags_done
    mov [rdi], ax
    add rsi, 2
    add rdi, 2
    jmp flags_loop
flags_done:
    mov word ptr [rdi], 32
    add rdi, 2
    mov rsi, r14
rest_loop:
    mov ax, [rsi]
    mov [rdi], ax
    add rsi, 2
    add rdi, 2
    test ax, ax
    jne rest_loop
    mov dword ptr [r13], 2
ready:
    lea rax, [r13 + 8]
    jmp done
spin:
    pause
    jmp try_lock
 overflow:
    mov dword ptr [r13], 3
fallback:
    mov rax, r12
 done:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
flag_text:
    .byte 0
