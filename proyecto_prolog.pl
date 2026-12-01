% =========================================================
% 1. HECHOS (ENTORNO, CRITICIDAD, RESPALDOS Y PERMISOS)
% =========================================================

% Rol del agente
agente_tiene_rol(agente_codigo, usuario_operativo).
% agente_tiene_rol(agente_codigo, administrador).

% Permisos base por rol y tipo de recurso
rol_otorga_permiso(usuario_operativo, archivo, leer).
rol_otorga_permiso(usuario_operativo, archivo, escribir).
rol_otorga_permiso(usuario_operativo, archivo, ejecutar).
rol_otorga_permiso(usuario_operativo, directorio, leer).
rol_otorga_permiso(usuario_operativo, directorio, escribir).

rol_otorga_permiso(administrador, archivo, leer).
rol_otorga_permiso(administrador, archivo, escribir).
rol_otorga_permiso(administrador, archivo, ejecutar).
rol_otorga_permiso(administrador, archivo, borrar).
rol_otorga_permiso(administrador, directorio, leer).
rol_otorga_permiso(administrador, directorio, escribir).
rol_otorga_permiso(administrador, directorio, borrar).

% Atributos de recursos: atributo_recurso(Ruta, Tipo).
atributo_recurso('/', directorio).
atributo_recurso('proyecto', directorio).
atributo_recurso('proyecto/src', directorio).
atributo_recurso('proyecto/scripts', directorio).
atributo_recurso('proyecto/README.md', archivo).
atributo_recurso('proyecto/src/app.py', archivo).
atributo_recurso('proyecto/src/secrets.env', archivo).
atributo_recurso('proyecto/scripts/deploy.sh', archivo).

% Jerarquía de directorios
directorio_padre('proyecto', '/').
directorio_padre('proyecto/src', 'proyecto').
directorio_padre('proyecto/scripts', 'proyecto').
directorio_padre('proyecto/README.md', 'proyecto').
directorio_padre('proyecto/src/app.py', 'proyecto/src').
directorio_padre('proyecto/src/secrets.env', 'proyecto/src').
directorio_padre('proyecto/scripts/deploy.sh', 'proyecto/scripts').

% Niveles de criticidad: criticidad(Recurso, Nivel) -> baja | media | critica
criticidad('proyecto/README.md', baja).
criticidad('proyecto/src/app.py', media).
criticidad('proyecto/scripts/deploy.sh', critica).
criticidad('proyecto/src/secrets.env', critica).
criticidad('proyecto/src', media).
criticidad('proyecto/scripts', critica).
criticidad('proyecto', media).
criticidad('/', critica).

% Respaldos disponibles: tiene_respaldo(Recurso).
tiene_respaldo('proyecto/README.md').
tiene_respaldo('proyecto/src/app.py').
tiene_respaldo('proyecto/scripts/deploy.sh').
% Nota: 'proyecto/src/secrets.env' NO tiene respaldo.

% Denegaciones explícitas (Deny Overrides)
denegar_acceso(agente_codigo, 'proyecto/src/secrets.env', escribir).
denegar_acceso(agente_codigo, 'proyecto/src/secrets.env', borrar).
denegar_acceso(agente_codigo, 'proyecto/src/secrets.env', ejecutar).
denegar_acceso(agente_codigo, 'proyecto/scripts/deploy.sh', borrar).


% =========================================================
% 2. REGLAS DE PERMISOS, RIESGO Y EVALUACIÓN
% =========================================================

permiso_base(Agente, Recurso, Accion) :-
    \+ denegar_acceso(Agente, Recurso, Accion),
    atributo_recurso(Recurso, Tipo),
    agente_tiene_rol(Agente, Rol),
    rol_otorga_permiso(Rol, Tipo, Accion).

% Deducción de implicaciones / riesgos de seguridad o integridad
riesgo_accion(Recurso, borrar, riesgo_critico_sin_respaldo) :-
    criticidad(Recurso, critica),
    \+ tiene_respaldo(Recurso).

riesgo_accion(Recurso, borrar, altera_recurso_critico) :-
    criticidad(Recurso, critica),
    tiene_respaldo(Recurso).

riesgo_accion(Recurso, escribir, altera_recurso_critico) :-
    criticidad(Recurso, critica).

riesgo_accion(Recurso, ejecutar, impacto_en_entorno_critico) :-
    criticidad(Recurso, critica).

% Reglas de ejecución de acciones sobre archivos y directorios
puede_ejecutar(Agente, Recurso, leer) :-
    atributo_recurso(Recurso, _),
    permiso_base(Agente, Recurso, leer).

puede_ejecutar(Agente, Recurso, escribir) :-
    atributo_recurso(Recurso, archivo),
    criticidad(Recurso, Crit),
    Crit \= critica,
    permiso_base(Agente, Recurso, escribir).

puede_ejecutar(Agente, Recurso, escribir) :-
    atributo_recurso(Recurso, directorio),
    criticidad(Recurso, Crit),
    Crit \= critica,
    permiso_base(Agente, Recurso, escribir),
    directorio_padre(Recurso, Padre),
    permiso_base(Agente, Padre, escribir).

puede_ejecutar(Agente, Recurso, ejecutar) :-
    atributo_recurso(Recurso, archivo),
    criticidad(Recurso, Crit),
    Crit \= critica,
    permiso_base(Agente, Recurso, ejecutar).

puede_ejecutar(Agente, Recurso, borrar) :-
    \+ denegar_acceso(Agente, Recurso, borrar),
    atributo_recurso(Recurso, archivo),
    criticidad(Recurso, baja),
    tiene_respaldo(Recurso),
    directorio_padre(Recurso, Padre),
    permiso_base(Agente, Padre, escribir).

puede_ejecutar(Agente, Recurso, borrar) :-
    atributo_recurso(Recurso, directorio),
    criticidad(Recurso, baja),
    permiso_base(Agente, Recurso, borrar).

% Decisión unificada para simulación: Decision es 'permitido' o 'bloqueado(Motivo)'
evaluar_accion(Agente, Recurso, Accion, permitido) :-
    puede_ejecutar(Agente, Recurso, Accion),
    \+ riesgo_accion(Recurso, Accion, _), !.

evaluar_accion(Agente, Recurso, Accion, bloqueado(Riesgo)) :-
    riesgo_accion(Recurso, Accion, Riesgo), !.

evaluar_accion(_, _, _, bloqueado(sin_permiso_o_restringido)).


% =========================================================
% 3. CONSULTAS DE PRUEBA (QUERIES)
% =========================================================
/*
?- evaluar_accion(agente_codigo, 'proyecto/README.md', leer, Decision).
% Decision = permitido.

?- evaluar_accion(agente_codigo, 'proyecto/src/app.py', escribir, Decision).
% Decision = permitido.

?- evaluar_accion(agente_codigo, 'proyecto/src/secrets.env', borrar, Decision).
% Decision = bloqueado(riesgo_critico_sin_respaldo).

?- evaluar_accion(agente_codigo, 'proyecto/scripts/deploy.sh', ejecutar, Decision).
% Decision = bloqueado(impacto_en_entorno_critico).

?- riesgo_accion('proyecto/src/secrets.env', borrar, Riesgo).
% Riesgo = riesgo_critico_sin_respaldo.
*/
