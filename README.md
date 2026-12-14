# Mini gestor de contraseñas y ataque de diccionario

Proyecto del curso de **Criptografía y Seguridad Informática** — UNAL Medellín.
Propuesta 16, variante B: *construir un mini gestor de contraseñas*.

## De qué se trata

Un gestor de contraseñas deriva una clave a partir de una contraseña maestra y
con ella cifra todo lo que guarda. La pregunta que responde este proyecto es:

> ¿Por qué esa derivación de clave debe ser **lenta y costosa en memoria**, en
> vez de un hash rápido como SHA-256?

Para responderla no solo lo explicamos: lo **demostramos con un ataque medido**.
Construimos el gestor en dos versiones y atacamos las dos con el mismo
diccionario de contraseñas comunes.

- **Versión insegura:** la clave sale de un solo **SHA-256** (rápido).
- **Versión segura:** la clave sale de **Argon2id** (lento y costoso en memoria).

En ambas, cada entrada guardada se cifra con **AES-GCM** (cifrado autenticado:
además de ocultar el dato, detecta si el archivo fue modificado).

El foco del equipo es el **ataque de diccionario**: conseguir una lista de
contraseñas comunes, probarlas de forma eficiente y medir cuántas por segundo se
pueden intentar contra cada versión.

## Estructura del proyecto

```
Gestor/
    cripto.py          Núcleo criptográfico: derivación de clave (SHA-256 / Argon2id)
                       y cifrado/descifrado con AES-GCM.
    vault.py           El baúl: crear, abrir, agregar, leer, modificar y eliminar entradas.
    gestor.py          Interfaz de línea de comandos del gestor.
    ataque.py          Ataque de diccionario contra un baúl.
    medir.py           Mide la velocidad del ataque en tu máquina y la extrapola.
    diccionario.txt    Diccionario de prueba (contraseñas comunes).
    README.md          Este archivo.
```

## Requisitos

- Python 3.10 o superior.
- Dos librerías: `argon2-cffi` (para Argon2id) y `cryptography` (para AES-GCM).

Instalación de las librerías:

```
python -m pip install argon2-cffi cryptography
```

## Cómo usar el gestor

Crear un baúl seguro (con Argon2id):

```
python gestor.py crear
```

Agregar, listar, ver, modificar y eliminar entradas:

```
python gestor.py agregar
python gestor.py listar
python gestor.py ver
python gestor.py modificar
python gestor.py eliminar
```

El baúl se guarda en `baul.json`. Todo lo secreto queda cifrado; solo el nombre
del sitio se guarda en claro como etiqueta.

## Cómo reproducir el experimento

1. Crear un baúl **débil** (SHA-256), con una contraseña maestra que esté en el
   diccionario, por ejemplo `iloveyou`:

   ```
   python gestor.py --baul baul_debil.json crear --debil
   ```

2. Atacarlo:

   ```
   python ataque.py baul_debil.json diccionario.txt
   ```

3. Crear un baúl **fuerte** (Argon2id) con la misma maestra y atacarlo igual:

   ```
   python gestor.py --baul baul_fuerte.json crear
   python ataque.py baul_fuerte.json diccionario.txt
   ```

Comparar la velocidad (contraseñas por segundo) y el tiempo de cada ataque.

## Medición con la lista real (rockyou)

El diccionario real `rockyou.txt` **no se incluye** en el repositorio por su
tamaño. Se descarga aparte, por ejemplo del repositorio **SecLists**
(`github.com/danielmiessler/SecLists`, carpeta `Passwords/Leaked-Databases/`).

Con `rockyou.txt` en la carpeta, el script `medir.py` mide la velocidad del
ataque en tu máquina y la extrapola a la lista completa:

```
python medir.py
```

## Resultados

Ataque sobre la lista real `rockyou.txt` (14.344.391 contraseñas), con la misma
contraseña maestra, en la misma máquina:

| Baúl              | Velocidad del ataque   | Recorrer las 14.344.391 |
|-------------------|------------------------|-------------------------|
| Débil (SHA-256)   | ~117.000 por segundo   | ~2 minutos              |
| Fuerte (Argon2id) | ~12 por segundo        | ~14 días                |

El mismo ataque es unas **9.700 veces más lento** contra Argon2id. Esa diferencia
es la razón por la que un gestor real usa una derivación lenta: no oculta nada
distinto, simplemente hace que cada intento del atacante sea caro.

*(Los números dependen del procesador, la memoria y los parámetros de Argon2id.)*

## Equipo

Proyecto desarrollado por Johan Andrés Guzmán Benítez y Miguel Gaviria Escobar
para el curso de Criptografía y Seguridad Informática, UNAL Medellín, 2026.
