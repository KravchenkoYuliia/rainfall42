# Level00

gets() doesn't check the input size. We can overflow the stack to override the return address and run our own shellcode as the SUID (Set User ID) owner (flag00).

Fix: replace gets() with fgets(credentials, sizeof(credentials), stdin) which limits how many bytes it reads.

## Find a flag

### 1. Inspect the repository
```bash
ls -l
-rwsr-x--- 1 flag00  level00 16792 Jun  9  2026 case
-r--r--r-- 1 level00 level00  2416 Jun  9  2026 case.c
```

The executable `case` has `s` in permissions, which means during the execution unpriveleged user `level00` has permissions of privileged user `flag00`( `flag00` has the password for the next level ).

In case.c we see:    
```c
 char credentials[64];
 gets(credentials)
 ```
With no check of credentials size. If input is more than 64 we get **Segmentation fault (core dumped)**.
It is an stack buffer overflow. We can exploit it.

## 2. Stack buffer overflow attack

> The stack is a special area in memory that stores temporary data such as function parameters, local variables, and return addresses. 

>When a buffer on the stack is overrun, the extra data can overwrite other important information, such as the function’s return address.

> A serious risk is hijacking control flow. By carefully crafting the input, an attacker can overwrite the return address of a function on the stack. When the function returns, instead of jumping back to the expected location, the program may jump to attacker-controlled code. For example, an attacker could redirect execution to a hidden function or inject malicious code that the program executes, effectively giving the attacker control over the system.

from [Medium: Understanding Stack-Based Buffer Overflow](https://medium.com/@sag07.t/understanding-stack-based-buffer-overflow-b6dd93d34f6a)

### 2.1 Find the Offset

Show the assembly code of function `auth_loop` in case.c:  
``` bash
gdb -nx ./case
b auth_loop
r
disas auth_loop
```

We see:
``` assembly
   0x000000000040150c <+0>:	endbr64
   0x0000000000401510 <+4>:	push   %rbp
```
Add 8 bytes to the Stack

``` assembly
   0x000000000040158a <+126>:	call   0x401170 <fflush@plt>
   0x000000000040158f <+131>:	lea    -0x50(%rbp),%rax
   0x0000000000401593 <+135>:	mov    %rax,%rdi
   0x0000000000401596 <+138>:	call   0x401160 <gets@plt>
```

``` assembly
lea    -0x50(%rbp),%rax
```
`lea` calculates the addresses, takes the address of Base Pointer(base stack frame) `rbp`, subtracts 0x50(hexa of 80 bytes) from it and put the result to `rax`.

``` assembly
mov    %rax,%rdi
```
Puts the result to rdi (first parameter) to call `gets` function.

It gives us the offset to the buffer. Which is:  
```
80(buffer size) + 8 (Base pointer size) = 88
```

The distance from the buffer start to the return address is 88 bytes. It is our offset.

### 2.2 Get the address of the buffer

Just print it in gdb:
```bash
p/x $rbp-0x50
$1 = 0x7fffffffe1d0
```

### 2.3 Script with shellcode

We want that the program opens a shell by overwritting its return address. Inside this shell we will have `flag00`'s priviledges.

To run command `/bin/sh` we transform it to pure bytes, to shellcode and put some "\x90" before shellcode.

"\x90" is NOP (No Operations) so it is skiped by the processor and it arrives to the shellcode.  
[ NOP NOP NOP NOP ... NOP ][ shellcode ]

## 3. Run the script

``` bash
python3 script.py
```

When a new shell opens get the flag:
``` bash
cat /home/flag00/.pass
```

## Notes

`pwntools` - library to work with exploits (shellcode, payload)  
`Payload` - actual code or data inside an attack that carries out the damage  
`Shellcode` - compact, executable machine code used as a payload to exploit a software vulnerability and run commands—often spawning a command shell (like /bin/sh or cmd.exe) with the privileges of the compromised process.  
`Control-flow hijacking` - security attack where an attacker redirects where a program—or an AI agent workflow—goes next so it runs code or actions the attacker controls instead of the intended path.