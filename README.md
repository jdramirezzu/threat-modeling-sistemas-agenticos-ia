# Threat Modeling de Sistemas Agénticos de IA

Taller final del curso de Ciberseguridad con IA: análisis de amenazas (threat modeling) sobre **ProcurePilot Agent**, un agente de compras corporativas que consulta un ERP, crea requisiciones, solicita aprobaciones y notifica a proveedores a través de un Tool Gateway (MCP).

**Integrantes:** Juan José Aguado, Juan David Cruz, Juan Diego Ramírez

## Contenido

| Archivo | Descripción |
| --- | --- |
| `solution.md` | Entregable: informe exportado desde el laboratorio con las 7 tareas completas. |
| `taller threat modelling genai.html` | Laboratorio interactivo *ProcurePilot Agent — Threat Modeling Assessment*. |
| `cargar_respuestas_consola.js` | Script que carga las respuestas de `solution.md` en el laboratorio para exportarlo desde la app. |

## Resumen del análisis

| ID | Amenaza | Severidad | Técnica ATLAS (candidata) |
| --- | --- | --- | --- |
| T1 | Instrucciones no confiables en cotizaciones de proveedores (inyección indirecta de prompt vía RAG) | Alta | AML.T0051 |
| T2 | Aprobación de compras no autorizada (confused deputy / elusión de segregación de funciones) | Alta | AML.T0053 |
| T3 | Exfiltración de datos mediante notificaciones a proveedores | Alta | AML.T0053 |

**Priorización de riesgo:** T1 > T3 > T2. La secuencia de corrección empieza por quick wins (retirar la herramienta de aprobación del agente, destinatarios resueltos por el servicio) y continúa con autorización determinística en el Tool Gateway, que reduce el impacto de los tres riesgos.

El informe distingue entre riesgos potenciales y controles cuya existencia no puede determinarse con la información del escenario; los mapeos a MITRE ATLAS son referencias de investigación, no vulnerabilidades confirmadas.

## Cómo regenerar `solution.md` desde el laboratorio

1. Abrir `taller threat modelling genai.html` en el navegador.
2. Abrir la consola de desarrollador (F12) y pegar el contenido de `cargar_respuestas_consola.js`.
3. Pulsar **solution.md** → **Exportar solution.md** (los nombres de los integrantes ya quedan cargados).

> Simulación educativa: no se ejecutaron acciones sobre ningún ERP ni agente real.
