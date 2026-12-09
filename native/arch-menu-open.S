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
mov rax,[rdi]
mov esi,[rdi+0x3b4]
.ifdef ALLOC_TOKEN
call [rax+0x12345678]
.else
call [rax+0x4f8]
.endif
mov r14d,eax
mov edi,24
.ifdef ALLOC_TOKEN
movabs rsi,0x123456789abcdef0
.endif
.byte 0xe8
.long 0x11223344
mov [rsp],rax
mov qword ptr [rsp+8],1
mov qword ptr [rsp+16],1
mov qword ptr [rax],0
mov dword ptr [rax+4],0x3e800000
mov dword ptr [rax+8],1
mov dword ptr [rax+12],13
mov qword ptr [rax+16],250000
mov rdi,r13
mov rsi,r14
shl rsi,32
or rsi,15615
xor edx,edx
mov rcx,rsp
.byte 0xe8
.long 0x22334455
mov rdi,[rsp]
mov esi,24
.byte 0xe8
.long 0x33445566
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
