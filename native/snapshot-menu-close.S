.intel_syntax noprefix
.text
push rbp
mov rbp,rsp
push rbx
push r12
push r13
push r14
sub rsp,32
mov rbx,rdi
mov r12,rsi
mov r13,[rdi+0x4c0]
test r13,r13
jz done
mov rax,[rdi]
mov esi,[rdi+0x3bc]
call [rax+0x4f0]
mov rsi,rax
shl rsi,32
or rsi,11518
mov dword ptr [rsp],0x3f000000
mov dword ptr [rsp+4],0x3f400000
mov dword ptr [rsp+8],1
mov dword ptr [rsp+12],13
mov qword ptr [rsp+16],250000
mov rdi,r13
movabs rdx,0x100000000
.byte 0xe8
.long 0x22334455
done:
mov rdi,rbx
mov rsi,r12
add rsp,32
pop r14
pop r13
pop r12
pop rbx
pop rbp
.byte 0xe9
.long 0x44556677
