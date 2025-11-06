import math
import random

# Funções auxiliares:

def mdc(a, b):
    while b != 0:
        temp = b
        b = a % b
        a = temp
    return a

def mdc_estendido(a, b):
    if a == 0:
        return b, 0, 1
    xAnterior, x = 1, 0
    yAnterior, y = 0, 1

    while b != 0:
        q = a // b
        a, b = b, a % b
        xAnterior, x = x, xAnterior - q * x
        yAnterior, y = y, yAnterior - q * y
    return a, xAnterior, yAnterior

def eh_primo(n):
    if n < 2:
        return False
    if n == 2:
        return True
    if n % 2 == 0:
        return False
    
    raiz = math.isqrt(n)
    for i in range(3, raiz + 1, 2):
        if n % i == 0:
            return False
    
    return True

def inverso_modular(e, phi_n):
    mdc, x, y = mdc_estendido(e, phi_n)

    if mdc != 1:
        raise ValueError("O inverso modular não existe")
    return x % phi_n

def exponenciacao_modular(base, expoente, modulo):
    resultado = 1

    base = base % modulo
    while expoente > 0:
        if expoente % 2 == 1:
            resultado = (resultado * base) % modulo
        expoente = expoente >> 1
        base = (base * base) % modulo
    return resultado

# Funções principais do RSA:

def gerar_chaves(p, q):
    if not eh_primo(p) or not eh_primo(q):
         raise ValueError("Os valores devem ser primos")

    n = p * q
    phi_n = (p - 1) * (q - 1)
    e = 3
    while mdc(e, phi_n) != 1:
        e += 2
    d = inverso_modular(e, phi_n)
    return ((e, n), (d, n))

def criptografar(mensagem_int, chave_publica):
    e, n = chave_publica
    cifrado = exponenciacao_modular(mensagem_int, e, n)   
    return cifrado

def descriptografar(cifrado_int, chave_privada):
    d, n = chave_privada
    original = exponenciacao_modular(cifrado_int, d, n)
    return original