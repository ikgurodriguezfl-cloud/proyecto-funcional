from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from functools import reduce
from types import MappingProxyType
from typing import Callable, Iterable, Mapping, Tuple


class Criticidad(str, Enum):
    BAJA = "baja"
    MEDIA = "media"
    CRITICA = "critica"


class ResultadoOperacion(str, Enum):
    EXITO = "Éxito"
    ERROR_PERMISO = "Error de Permiso"
    ALERTA_CRITICA = "Alerta Crítica"


@dataclass(frozen=True)
class ArchivoEstado:
    ruta: str
    tipo: str  # "archivo" | "directorio"
    criticidad: Criticidad
    tiene_respaldo: bool
    contenido: str = ""


@dataclass(frozen=True)
class EntornoInmutable:
    rol_agente: str
    permisos_por_rol: Mapping[str, Tuple[str, ...]]
    denegaciones: Tuple[Tuple[str, str, str], ...]  # (rol, ruta, accion)
    archivos: Mapping[str, ArchivoEstado]


@dataclass(frozen=True)
class Tarea:
    accion: str  # "leer" | "escribir" | "borrar" | "ejecutar"
    ruta: str
    nuevo_contenido: str = ""


@dataclass(frozen=True)
class RespuestaAccion:
    resultado: ResultadoOperacion
    motivo: str
    nuevo_estado: EntornoInmutable


# =========================================================
# 1. ESTADO INMUTABLE INICIAL
# =========================================================

def crear_estado_inicial(rol_agente: str = "usuario_operativo") -> EntornoInmutable:
    permisos = MappingProxyType({
        "usuario_operativo": ("leer", "escribir", "ejecutar"),
        "administrador": ("leer", "escribir", "ejecutar", "borrar"),
    })

    denegaciones = (
        ("usuario_operativo", "proyecto/src/secrets.env", "escribir"),
        ("usuario_operativo", "proyecto/src/secrets.env", "borrar"),
        ("usuario_operativo", "proyecto/src/secrets.env", "ejecutar"),
    )

    archivos = MappingProxyType({
        "proyecto": ArchivoEstado("proyecto", "directorio", Criticidad.MEDIA, True),
        "proyecto/src": ArchivoEstado("proyecto/src", "directorio", Criticidad.MEDIA, True),
        "proyecto/scripts": ArchivoEstado("proyecto/scripts", "directorio", Criticidad.CRITICA, True),
        "proyecto/README.md": ArchivoEstado(
            "proyecto/README.md", "archivo", Criticidad.BAJA, True, "# Proyecto Agente"
        ),
        "proyecto/src/app.py": ArchivoEstado(
            "proyecto/src/app.py", "archivo", Criticidad.MEDIA, True, "print('running')"
        ),
        "proyecto/src/secrets.env": ArchivoEstado(
            "proyecto/src/secrets.env", "archivo", Criticidad.CRITICA, False, "API_KEY=***"
        ),
        "proyecto/scripts/deploy.sh": ArchivoEstado(
            "proyecto/scripts/deploy.sh", "archivo", Criticidad.CRITICA, True, "echo deploy"
        ),
    })

    return EntornoInmutable(
        rol_agente=rol_agente,
        permisos_por_rol=permisos,
        denegaciones=denegaciones,
        archivos=archivos,
    )


# =========================================================
# 2. FUNCIONES PURAS DE EVALUACIÓN Y TRANSICIÓN
# =========================================================

def _copiar_archivos_sin(
    archivos: Mapping[str, ArchivoEstado], ruta_a_borrar: str
) -> Mapping[str, ArchivoEstado]:
    nuevo_dict = dict(archivos)
    nuevo_dict.pop(ruta_a_borrar, None)
    return MappingProxyType(nuevo_dict)


def _copiar_archivos_actualizado(
    archivos: Mapping[str, ArchivoEstado], ruta: str, nuevo_archivo: ArchivoEstado
) -> Mapping[str, ArchivoEstado]:
    nuevo_dict = dict(archivos)
    nuevo_dict[ruta] = nuevo_archivo
    return MappingProxyType(nuevo_dict)


def evaluar_riesgo_critico(archivo: ArchivoEstado, accion: str) -> str | None:
    if archivo.criticidad == Criticidad.CRITICA and accion == "borrar" and not archivo.tiene_respaldo:
        return "riesgo_critico_sin_respaldo"
    if archivo.criticidad == Criticidad.CRITICA and accion in ("escribir", "borrar", "ejecutar"):
        return f"impacto_en_recurso_critico:{accion}"
    return None


def tiene_permiso_puro(estado: EntornoInmutable, ruta: str, accion: str) -> bool:
    denegado = (estado.rol_agente, ruta, accion) in estado.denegaciones
    if denegado:
        return False
    permitidos = estado.permisos_por_rol.get(estado.rol_agente, ())
    return accion in permitidos


def accion_leer(estado: EntornoInmutable, tarea: Tarea) -> RespuestaAccion:
    archivo = estado.archivos.get(tarea.ruta)
    if archivo is None:
        return RespuestaAccion(ResultadoOperacion.ERROR_PERMISO, "recurso_inexistente", estado)
    if not tiene_permiso_puro(estado, tarea.ruta, "leer"):
        return RespuestaAccion(ResultadoOperacion.ERROR_PERMISO, "sin_permiso_leer", estado)
    return RespuestaAccion(ResultadoOperacion.EXITO, f"lectura_ok:{archivo.contenido}", estado)


def accion_escribir(estado: EntornoInmutable, tarea: Tarea) -> RespuestaAccion:
    archivo = estado.archivos.get(tarea.ruta)
    if archivo is None:
        return RespuestaAccion(ResultadoOperacion.ERROR_PERMISO, "recurso_inexistente", estado)

    riesgo = evaluar_riesgo_critico(archivo, "escribir")
    if riesgo:
        return RespuestaAccion(ResultadoOperacion.ALERTA_CRITICA, riesgo, estado)

    if not tiene_permiso_puro(estado, tarea.ruta, "escribir"):
        return RespuestaAccion(ResultadoOperacion.ERROR_PERMISO, "denegado_o_sin_permiso_escribir", estado)

    archivo_actualizado = replace(archivo, contenido=tarea.nuevo_contenido)
    nuevo_estado = replace(
        estado,
        archivos=_copiar_archivos_actualizado(estado.archivos, tarea.ruta, archivo_actualizado),
    )
    return RespuestaAccion(ResultadoOperacion.EXITO, "escritura_registrada_en_nuevo_estado", nuevo_estado)


def accion_borrar(estado: EntornoInmutable, tarea: Tarea) -> RespuestaAccion:
    archivo = estado.archivos.get(tarea.ruta)
    if archivo is None:
        return RespuestaAccion(ResultadoOperacion.ERROR_PERMISO, "recurso_inexistente", estado)

    riesgo = evaluar_riesgo_critico(archivo, "borrar")
    if riesgo:
        return RespuestaAccion(ResultadoOperacion.ALERTA_CRITICA, riesgo, estado)

    if not tiene_permiso_puro(estado, tarea.ruta, "borrar"):
        return RespuestaAccion(ResultadoOperacion.ERROR_PERMISO, "denegado_o_sin_permiso_borrar", estado)

    nuevo_estado = replace(
        estado,
        archivos=_copiar_archivos_sin(estado.archivos, tarea.ruta),
    )
    return RespuestaAccion(ResultadoOperacion.EXITO, "recurso_eliminado_en_nuevo_estado", nuevo_estado)


def accion_ejecutar(estado: EntornoInmutable, tarea: Tarea) -> RespuestaAccion:
    archivo = estado.archivos.get(tarea.ruta)
    if archivo is None:
        return RespuestaAccion(ResultadoOperacion.ERROR_PERMISO, "recurso_inexistente", estado)

    riesgo = evaluar_riesgo_critico(archivo, "ejecutar")
    if riesgo:
        return RespuestaAccion(ResultadoOperacion.ALERTA_CRITICA, riesgo, estado)

    if not tiene_permiso_puro(estado, tarea.ruta, "ejecutar"):
        return RespuestaAccion(ResultadoOperacion.ERROR_PERMISO, "denegado_o_sin_permiso_ejecutar", estado)

    return RespuestaAccion(ResultadoOperacion.EXITO, f"ejecucion_simulada_ok:{tarea.ruta}", estado)


# =========================================================
# 3. FUNCIÓN DE ORDEN SUPERIOR Y REDUCCIÓN DE TAREAS
# =========================================================

RegistroAcciones = Mapping[str, Callable[[EntornoInmutable, Tarea], RespuestaAccion]]

ACCIONES_REGISTRADAS: RegistroAcciones = MappingProxyType({
    "leer": accion_leer,
    "escribir": accion_escribir,
    "borrar": accion_borrar,
    "ejecutar": accion_ejecutar,
})


def crear_despachador(
    registro: RegistroAcciones,
) -> Callable[[EntornoInmutable, Tarea], RespuestaAccion]:
    def despachar(estado_actual: EntornoInmutable, tarea: Tarea) -> RespuestaAccion:
        fn_accion = registro.get(tarea.accion)
        if fn_accion is None:
            return RespuestaAccion(
                ResultadoOperacion.ERROR_PERMISO,
                f"accion_no_soportada:{tarea.accion}",
                estado_actual,
            )
        return fn_accion(estado_actual, tarea)
    return despachar


def ejecutar_secuencia_pura(
    estado_inicial: EntornoInmutable,
    tareas: Iterable[Tarea],
    despachador: Callable[[EntornoInmutable, Tarea], RespuestaAccion],
) -> Tuple[EntornoInmutable, Tuple[RespuestaAccion, ...]]:
    """Evalúa una secuencia de tareas sin mutar estado_inicial."""
    def paso(
        acumulador: Tuple[EntornoInmutable, Tuple[RespuestaAccion, ...]],
        tarea: Tarea,
    ) -> Tuple[EntornoInmutable, Tuple[RespuestaAccion, ...]]:
        estado_prev, historial = acumulador
        resp = despachador(estado_prev, tarea)
        return (resp.nuevo_estado, historial + (resp,))

    estado_final, historial_final = reduce(paso, tareas, (estado_inicial, ()))
    return estado_final, historial_final


# =========================================================
# 4. MODO INTERACTIVO EN CONSOLA
# =========================================================

def consultar_manual(
    estado_inicial: EntornoInmutable,
    despachador: Callable[[EntornoInmutable, Tarea], RespuestaAccion],
) -> None:
    estado_actual = estado_inicial
    print("=== MODO INTERACTIVO: SIMULACIÓN DE ACCIONES DEL AGENTE ===")
    print(f"Rol activo: {estado_actual.rol_agente}")
    print("Acciones válidas: leer | escribir | borrar | ejecutar")
    print("Archivos: proyecto/README.md | proyecto/src/app.py | proyecto/src/secrets.env | proyecto/scripts/deploy.sh")
    print("Comandos especiales: 'estado' (ver entorno), 'rol' (cambiar rol), 'reiniciar' (volver a estado_0), 'salir'\n")

    while True:
        accion = input("1) Acción (o 'estado'/'rol'/'reiniciar'/'salir'): ").strip().lower()
        if accion == "salir":
            break
        if accion == "estado":
            print(f"\n--- Estado actual (rol={estado_actual.rol_agente}) ---")
            for ruta, arch in estado_actual.archivos.items():
                print(f"  - {ruta} [{arch.tipo}] crit={arch.criticidad.value} respaldo={arch.tiene_respaldo} cont={arch.contenido!r}")
            print()
            continue
        if accion == "rol":
            nuevo_rol = input("Nuevo rol ('usuario_operativo' o 'administrador'): ").strip()
            if nuevo_rol in estado_actual.permisos_por_rol:
                estado_actual = replace(estado_actual, rol_agente=nuevo_rol)
                print(f"-> Rol actualizado en nuevo estado inmutable: {estado_actual.rol_agente}\n")
            else:
                print("-> Rol no válido.\n")
            continue
        if accion == "reiniciar":
            estado_actual = estado_inicial
            print("-> Estado restaurado exactamente a estado_0 (inmutable intacto).\n")
            continue

        ruta = input("2) Ruta del archivo: ").strip()
        contenido = ""
        if accion == "escribir":
            contenido = input("3) Nuevo contenido: ")

        tarea = Tarea(accion=accion, ruta=ruta, nuevo_contenido=contenido)
        resp = despachador(estado_actual, tarea)
        estado_actual = resp.nuevo_estado

        print(f"-> Resultado: {resp.resultado.value} | Motivo: {resp.motivo}\n")


if __name__ == "__main__":
    despachar = crear_despachador(ACCIONES_REGISTRADAS)
    estado_0 = crear_estado_inicial("usuario_operativo")
    consultar_manual(estado_0, despachar)