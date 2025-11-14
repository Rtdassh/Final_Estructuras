# Aplicación consola: Hash FNV-1, compresión Huffman, firma RSA
import sys,random,math,base64
# FNV-1 64-bit
def fnv1_64(s):
    h=1469598103934665603
    for b in s.encode():
        h=(h*1099511628211) & 0xFFFFFFFFFFFFFFFF
        h^=b
    return h
# Huffman compression
from heapq import heappush, heappop
class Node:
    def __init__(self,ch=None,f=0,left=None,right=None):
        self.ch=ch;self.f=f;self.left=left;self.right=right
    def __lt__(self,other):
        return self.f<other.f

def huffman_build(data):
    if not data: return {},b''
    freq={}
    for c in data: freq[c]=freq.get(c,0)+1
    heap=[]
    for ch,f in freq.items(): heappush(heap,Node(ch,f))
    while len(heap)>1:
        a=heappop(heap);b=heappop(heap)
        heappush(heap,Node(None,a.f+b.f,a,b))
    root=heap[0]
    codes={}
    def walk(node,prefix):
        if node.ch is not None: codes[node.ch]=prefix;return
        walk(node.left,prefix+'0');walk(node.right,prefix+'1')
    walk(root,'')
    return codes,root

def huffman_compress(s):
    codes,root=huffman_build(s)
    bitstr=''.join(codes[ch] for ch in s)
    pad=(8-len(bitstr)%8)%8
    bitstr+='0'*pad
    b=bytearray()
    for i in range(0,len(bitstr),8): b.append(int(bitstr[i:i+8],2))
    # serialize tree as simple mapping
    table='|'.join(f"{ord(k)}:{v}" for k,v in codes.items())
    return bytes(b),table.encode(),pad

def huffman_decompress(comp,table_bytes,pad):
    if not comp: return ''
    table={}
    for item in table_bytes.decode().split('|'):
        k,v=item.split(':');table[v]=chr(int(k))
    bitstr=''.join(f"{byte:08b}" for byte in comp)
    if pad: bitstr=bitstr[:-pad]
    out=[];cur=''
    for bit in bitstr:
        cur+=bit
        if cur in table: out.append(table[cur]);cur=''
    return ''.join(out)
# RSA: Miller-Rabin and generation
def is_prime(n,k=8):
    if n<2: return False
    small_primes=[2,3,5,7,11,13,17,19,23,29]
    for p in small_primes:
        if n%p==0: return n==p
    d=n-1;r=0
    while d%2==0: d//=2;r+=1
    for _ in range(k):
        a=random.randrange(2,n-2)
        x=pow(a,d,n)
        if x==1 or x==n-1: continue
        for _ in range(r-1):
            x=pow(x,2,n)
            if x==n-1: break
        else: return False
    return True

def gen_prime(bits):
    while True:
        p=random.getrandbits(bits)|1
        p |= (1<<bits-1)
        if is_prime(p): return p

def egcd(a,b):
    if b==0: return (1,0,a)
    x,y,g=egcd(b,a%b);return (y, x-(a//b)*y, g)

def gen_rsa(bits=1024):
    p=gen_prime(bits//2);q=gen_prime(bits//2)
    n=p*q;phi=(p-1)*(q-1)
    e=65537
    x,y,g=egcd(e,phi)
    d= x%phi
    return (e,n),(d,n)
# Main flow
def main():
    msg=input('Mensaje: ')
    h=fnv1_64(msg)
    print('Hash FNV-1 (64-bit):',hex(h))
    raw_size=len(msg.encode())
    comp,table,pad=huffman_compress(msg)
    print('Tamaño original:',raw_size,'bytes')
    print('Tamaño comprimido:',len(comp),'bytes')
    pub,priv=gen_rsa(1024)
    e,n=pub;d,_=priv
    print('Clave pública (e,n):',e,n)
    print('Clave privada (d,n):',d,n)
    # firmar hash reducido a n
    h_mod=h % n
    signature=pow(h_mod,d,n)
    print('Firma:',hex(signature))
    # simular envío
    packet={'comp':base64.b64encode(comp).decode(),'table':base64.b64encode(table).decode(),'pad':pad,'sig':signature,'pub':pub}
    inbox=[];inbox.append(packet)
    # receptor procesa
    rec=inbox[0]
    comp_r=base64.b64decode(rec['comp'])
    table_r=base64.b64decode(rec['table'])
    pad_r=rec['pad']
    sig_r=rec['sig']
    pub_r=rec['pub']
    dec=huffman_decompress(comp_r,table_r,pad_r)
    print('Mensaje recibido (descomprimido):',dec)
    h2=fnv1_64(dec)
    print('Hash recomputado:',hex(h2))
    # verificar firma
    h2_mod=h2 % pub_r[1]
    check=pow(sig_r,pub_r[0],pub_r[1])
    if check==h2_mod:
        print('Mensaje autentico y no modificado')
    else:
        print('Mensaje alterado o firma no válida')

def main():
    msg=''
    h=None
    comp=None
    table=None
    pad=None
    pub=None
    priv=None
    signature=None
    packet=None
    while True:
        print('\n1. ingresar mensaje')
        print('2. Calcular hash FNV-1')
        print('3. Comprimir el mensaje')
        print('4. firmar el hash con la clave privada rsa')
        print('5. Simular envio (mensaje comprimido + firma + clave publica)')
        print('6. Descomprimir y verificar firma (clave publica)')
        print('7. Mostrar si el mensaje es autentico o alterado')
        print('0. salir')
        op=input('> ')
        if op=='1':
            msg=input('Mensaje: ')
        elif op=='2':
            if msg:
                h=fnv1_64(msg)
                print('Hash:',hex(h))
        elif op=='3':
            if msg:
                comp,table,pad=huffman_compress(msg)
                print('Comprimido:',len(comp),'bytes')
        elif op=='4':
            if h is not None:
                pub,priv=gen_rsa(1024)
                e,n=pub;d,_=priv
                signature=pow(h % n,d,n)
                print('Firma lista')
        elif op=='5':
            if comp and signature and pub:
                packet={'comp':base64.b64encode(comp).decode(),'table':base64.b64encode(table).decode(),'pad':pad,'sig':signature,'pub':pub}
                print('Enviado')
        elif op=='6':
            if packet:
                comp_r=base64.b64decode(packet['comp'])
                table_r=base64.b64decode(packet['table'])
                pad_r=packet['pad']
                dec=huffman_decompress(comp_r,table_r,pad_r)
                print('Recibido:',dec)
                h2=fnv1_64(dec)
                check=pow(packet['sig'],packet['pub'][0],packet['pub'][1])
                if check==h2 % packet['pub'][1]:
                    print('Autentico')
                else:
                    print('Alterado')
        elif op=='7':
            pass
        elif op=='0':
            break

if __name__=='__main__':
    main()