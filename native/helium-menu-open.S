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
mov r13,[rdi+0x4b8]
test r13,r13
jz done
.byte 0xe8
.long 0x55667788
mov esi,eax
mov rdi,rbx
mov rax,[rdi]
call [rax+0x4f8]
mov rsi,rax
shl rsi,32
or rsi,13614
mov qword ptr [rsp],0
mov dword ptr [rsp+4],0x3e800000
mov dword ptr [rsp+8],1
mov dword ptr [rsp+12],13
mov qword ptr [rsp+16],250000
mov rdi,r13
xor edx,edx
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
mov eax,[rsi+8]
add eax,-7
xor ecx,ecx
cmp eax,2
mov esi,0xc00
cmovae esi,ecx
.byte 0xe9
.long 0x44556677
