"""
Mide la velocidad del ataque en TU máquina y la extrapola a toda la lista.

Requisitos:
  - cripto.py y vault.py en la misma carpeta.
  - El diccionario rockyou.txt en la misma carpeta (descárgalo aparte).

Uso:
  python medir.py
"""

import os
import time

import cripto
import vault
import ataque

DICCIONARIO = "rockyou.txt"
MUESTRA_SHA = 100_000     # cuántas candidatas probar para medir SHA-256
MUESTRA_ARGON = 20        # Argon2 es lento: con pocas basta


def main():
    if not os.path.exists(DICCIONARIO):
        print(f"No encuentro '{DICCIONARIO}'. Descárgalo y ponlo en esta carpeta.")
        return

    # Baúles de prueba (uno débil, uno fuerte) con la misma maestra.
    for ruta, kdf in [("_bd.json", "debil"), ("_bf.json", "fuerte")]:
        if os.path.exists(ruta):
            os.remove(ruta)
        vault.crear_vault(ruta, "iloveyou", kdf=kdf)

    vd = ataque.cargar_vault("_bd.json")
    vf = ataque.cargar_vault("_bf.json")

    # Leemos una muestra de contraseñas reales del diccionario.
    with open(DICCIONARIO, encoding="utf-8", errors="ignore") as f:
        muestra = []
        for linea in f:
            muestra.append(linea.rstrip("\n"))
            if len(muestra) >= MUESTRA_SHA:
                break

    total = 14_344_391  # tamaño de rockyou completo

    # --- SHA-256 ---
    inicio = time.time()
    for c in muestra:
        ataque.probar_candidata(c, vd)
    dur = time.time() - inicio
    vel_sha = len(muestra) / dur
    seg_sha = total / vel_sha

    # --- Argon2id ---
    inicio = time.time()
    for c in muestra[:MUESTRA_ARGON]:
        ataque.probar_candidata(c, vf)
    dur = time.time() - inicio
    vel_arg = MUESTRA_ARGON / dur
    seg_arg = total / vel_arg

    print("=" * 52)
    print("RESULTADOS EN TU MÁQUINA")
    print("=" * 52)
    print(f"SHA-256  : {vel_sha:,.0f} contraseñas/segundo".replace(",", "."))
    print(f"           recorrer {total:,} -> {seg_sha/60:.1f} minutos".replace(",", "."))
    print(f"Argon2id : {vel_arg:,.1f} contraseñas/segundo".replace(",", "."))
    print(f"           recorrer {total:,} -> {seg_arg/86400:,.0f} días".replace(",", "."))
    print("-" * 52)
    print(f"El ataque es {vel_sha/vel_arg:,.0f} veces más lento con Argon2id.".replace(",", "."))

    os.remove("_bd.json")
    os.remove("_bf.json")


if __name__ == "__main__":
    main()
