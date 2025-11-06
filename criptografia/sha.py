import struct

# Funções auxiliares para SHA-1

def rotacao_esquerda(n, b):
    return ((n << b) | (n >> (32 - b))) & 0xFFFFFFFF

def sha_ch(x, y, z):
    return (x & y) ^ (~x & z)

def sha_parity(x, y, z):
    return x ^ y ^ z

def sha_maj(x, y, z):
    return (x & y) ^ (x & z) ^ (y & z)

def padding(mensagem_bytes):
    tamanho_bits_original = len(mensagem_bytes) * 8
    mensagem_preenchida = mensagem_bytes + b'\x80'
    while (len(mensagem_preenchida) % 64) != 56:
        mensagem_preenchida += b'\x00'
    #    O struct.pack('>Q', valor) faz exatamente isso:
    #    '>' significa big-endian, 'Q' significa unsigned long long (64 bits).
    mensagem_preenchida += struct.pack('>Q', tamanho_bits_original)
    
    return mensagem_preenchida

# Função principal do SHA-1

def sha1(mensagem):
    if isinstance(mensagem, str):
        mensagem = mensagem.encode('ascii')
    mensagem_preenchida = padding(mensagem)
    h0 = 0x67452301
    h1 = 0xEFCDAB89
    h2 = 0x98BADCFE
    h3 = 0x10325476
    h4 = 0xC3D2E1F0
    for i in range(0, len(mensagem_preenchida), 64):
        bloco = mensagem_preenchida[i : i+64]
        w = list(struct.unpack('>16I', bloco))
        for j in range(16, 80):
            novo_w = w[j-3] ^ w[j-8] ^ w[j-14] ^ w[j-16]
            w.append(rotacao_esquerda(novo_w, 1))
        a, b, c, d, e = h0, h1, h2, h3, h4
        for j in range(80):
            if 0 <= j <= 19:
                f = sha_ch(b, c, d)
                k = 0x5A827999
            elif 20 <= j <= 39:
                f = sha_parity(b, c, d)
                k = 0x6ED9EBA1
            elif 40 <= j <= 59:
                f = sha_maj(b, c, d)
                k = 0x8F1BBCDC
            else:
                f = sha_parity(b, c, d)
                k = 0xCA62C1D6
            temp = (rotacao_esquerda(a, 5) + f + e + k + w[j]) & 0xFFFFFFFF
            e = d
            d = c
            c = rotacao_esquerda(b, 30)
            b = a
            a = temp
        h0 = (h0 + a) & 0xFFFFFFFF
        h1 = (h1 + b) & 0xFFFFFFFF
        h2 = (h2 + c) & 0xFFFFFFFF
        h3 = (h3 + d) & 0xFFFFFFFF
        h4 = (h4 + e) & 0xFFFFFFFF
    return '%08x%08x%08x%08x%08x' % (h0, h1, h2, h3, h4)