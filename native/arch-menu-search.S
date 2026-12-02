.intel_syntax noprefix
.text
.global capture, clear, close_menu, route
capture:
.byte 0x4c,0x89,0x35
.long 0x11220001
.byte 0x48,0x8d,0x05
.long 0x11220002
.byte 0xe9
.long 0x11220003
clear:
.byte 0x48,0x3b,0x3d
.long 0x11220004
jne 1f
.byte 0x48,0xc7,0x05
.long 0x11220005
.long 0
1:
push rbp
mov rbp,rsp
push r14
.byte 0xe9
.long 0x11220006
close_menu:
.byte 0x48,0xc7,0x05
.long 0x11220007
.long 0
add rdi,0x7c8
mov esi,9
xor edx,edx
.byte 0xe9
.long 0x11220008
route:
cmp esi,32
jb 2f
cmp esi,126
jbe printable
cmp esi,160
jb 2f
cmp esi,0xd800
jb printable
cmp esi,0xdfff
jbe 2f
cmp esi,0xfffd
ja 2f
printable:
.byte 0x48,0x8b,0x05
.long 0x11220009
test rax,rax
je 2f
mov rdi,rax
mov rsi,rbx
.byte 0xe9
.long 0x1122000a
2:
.byte 0xe9
.long 0x1122000b

.global edit
edit:
    .byte 0x48,0x8b,0x3d
    .long 0x1122000c
    test rdi,rdi
    je original_dispatch
    .byte 0xe8
    .long 0x1122000d
    movzx eax,word ptr [rbx+0x88]
    cmp eax,8
    je text_edit
    cmp eax,27
    je escape_search
    cmp eax,46
    je text_edit
    cmp eax,35
    jb original_dispatch
    cmp eax,37
    jbe text_edit
    cmp eax,39
    je text_edit
    test byte ptr [rbx+0x50],4
    jz original_dispatch
    cmp eax,65
    je text_edit
    cmp eax,67
    je text_edit
    cmp eax,86
    je text_edit
    cmp eax,88
    jne original_dispatch
text_edit:
    .byte 0x48,0x8b,0x3d
    .long 0x1122000e
    test rdi,rdi
    je original_dispatch
    mov rsi,rbx
    .byte 0xe8
    .long 0x1122000f
    test al,al
    jz original_dispatch
    movzx eax,word ptr [rbx+0x88]
    cmp eax,8
    je maybe_restore
    cmp eax,46
    je maybe_restore
    cmp eax,88
    jne consumed
maybe_restore:
    .byte 0x48,0x8b,0x3d
    .long 0x11220015
    test rdi,rdi
    je consumed
    mov rax,[rdi+0x360]
    mov rax,[rax+0x10]
    cmp byte ptr [rax+0x2f],0
    jne consumed
    jmp restore_menu
escape_search:
    test byte ptr [rbx+0x50],0x1e
    jne original_dispatch
    .byte 0x48,0x8b,0x3d
    .long 0x11220016
    test rdi,rdi
    je original_dispatch
    mov rax,[rdi+0x360]
    mov rax,[rax+0x10]
    cmp byte ptr [rax+0x2f],0
    je original_dispatch
restore_menu:
    .byte 0xe8
    .long 0x11220017
consumed:
    .byte 0xe9
    .long 0x11220010
original_dispatch:
    cmp byte ptr [r15+0x20],0
    .byte 0xe9
    .long 0x11220011

.global allow_focus
allow_focus:
    test al,al
    jne focus_view
    .byte 0x4c,0x3b,0x35
    .long 0x11220012
    je focus_view
    .byte 0xe9
    .long 0x11220013
focus_view:
    .byte 0xe9
    .long 0x11220014
