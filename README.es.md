# Portfolio de automatización SOC

Ingeniería de detección, automatización de seguridad y un agente de triaje asistido por
IA para un SOC con Microsoft Sentinel / Defender XDR. Todo se puede ejecutar y probar.

> 🇬🇧 La documentación completa está en inglés: [README.md](README.md)

## Qué hay

- **Detecciones (`detections/`)**: 7 reglas analíticas de Sentinel en KQL (identidad,
  correo, endpoint y AWS), mapeadas a MITRE ATT&CK, con severidad dinámica y notas de
  triaje y ajuste en [`docs/detection-notes.md`](docs/detection-notes.md).
- **Threat hunting (`hunting/`)**: 3 consultas de caza.
- **Detection-as-code (`tools/detections.py`)**: un validador revisa cada regla en CI
  (tácticas, técnicas, frecuencias, columnas de las entidades) y genera la tabla de
  cobertura MITRE.
- **Enriquecimiento (`src/soc_toolkit/`)**: extrae IOCs aunque vengan "defanged",
  consulta VirusTotal y AbuseIPDB con caché y límite de peticiones, y explica cada
  veredicto.
- **Integración (`integrations/azure-function/`)**: el enriquecimiento como Azure
  Function para usarlo desde un playbook de Sentinel (Logic App).
- **Agente de triaje (`src/soc_toolkit/triage/`)**: un agente con Claude que investiga un
  incidente con herramientas de solo lectura y entrega un informe con veredicto, línea
  temporal, MITRE y acciones recomendadas.

## Por qué el agente es seguro de usar

- Solo puede leer: no tiene herramientas para bloquear, deshabilitar ni borrar.
- Toda acción de contención queda marcada como "requiere aprobación", diga lo que diga
  el modelo.
- Cada entidad y cada hora del informe se comprueban contra lo que devolvieron las
  herramientas. Lo que no aparezca en la evidencia se retira y se señala.
- Los datos de las herramientas se tratan como no confiables. El correo de phishing del
  escenario esconde una instrucción para que la IA cierre el incidente como falso
  positivo, y el agente la reporta en lugar de obedecerla.

## Probarlo sin clave de API

```bash
pip install -e ".[dev]"
soc-triage INC-2026-1042 --replay samples/replays/INC-2026-1042.json
```

Reproduce un caso de BEC ficticio (phishing → MFA fatigue → regla de reenvío oculta →
correo falso a un proveedor pidiendo cambiar la cuenta bancaria). Las herramientas, los
guardarraíles y el informe se ejecutan de verdad; solo las decisiones del modelo están
pregrabadas. Resultado: [`docs/sample-triage-report.md`](docs/sample-triage-report.md).

Con clave de Anthropic: `soc-triage INC-2026-1042 --language Spanish`.
