"""Message language: English by default, Spanish with --lang es or NOTARY_LANG=es.

The source texts are the original Spanish messages; t() looks each one up in
CATALOGUE and returns the English text unless Spanish was requested.
"""

import contextlib
import os
import re
from collections.abc import Iterator

ENV_VAR = "NOTARY_LANG"
SUPPORTED_LANGUAGES = ("en", "es")
DEFAULT_LANGUAGE = "en"

_explicit_language: str | None = None


def _normalise(value: str | None) -> str | None:
    """Reduce es_ES.UTF-8-style values to a supported language code, or None."""
    if not value:
        return None
    code = re.split(r"[_.@-]", value.strip().lower(), maxsplit=1)[0]
    return code if code in SUPPORTED_LANGUAGES else None


def get_language() -> str:
    """Language in force: the explicit one, else NOTARY_LANG, else English."""
    return _explicit_language or _normalise(os.environ.get(ENV_VAR)) or DEFAULT_LANGUAGE


def set_language(language: str | None) -> str | None:
    """Force a language (None goes back to the environment); returns the previous one."""
    global _explicit_language
    if language is not None and language not in SUPPORTED_LANGUAGES:
        raise ValueError(f"unsupported language: {language!r}")
    previous, _explicit_language = _explicit_language, language
    return previous


@contextlib.contextmanager
def use_language(language: str | None) -> Iterator[None]:
    previous = set_language(language)
    try:
        yield
    finally:
        set_language(previous)


def t(message: str, **values) -> str:
    """Return message in the current language, filling its {placeholders}."""
    if get_language() == "en":
        message = CATALOGUE.get(message, message)
    return message.format(**values) if values else message


# Spanish source text -> English text.
CATALOGUE = {
    'Los atributos firmados no tienen la codificación DER SET OF esperada.':
        'The signed attributes do not have the expected DER SET OF encoding.',
    'la evidencia LTV exige un sello de tiempo previo (CAdES-T)':
        'LTV evidence requires a prior timestamp (CAdES-T)',
    'el documento indicado no coincide con el contenido adjunto en la firma':
        'the given document does not match the content attached to the signature',
    'ese certificado ya ha firmado este archivo':
        'that certificate has already signed this file',
    "la respuesta OCSP no es 'successful'":
        "the OCSP response is not 'successful'",
    'Idioma de los mensajes: en (inglés, por defecto) o es (español). También se puede fijar con la variable de entorno NOTARY_LANG.':
        'Message language: en (English, the default) or es (Spanish). It can also be set with the NOTARY_LANG environment variable.',
    'Muestra los lectores, el DNIe, sus certificados y el estado del PIN.':
        'Shows the readers, the DNIe, its certificates and the PIN status.',
    'Firma un archivo y añade un sello de tiempo RFC 3161.':
        'Signs a file and adds an RFC 3161 timestamp.',
    'Muestra, fija o reinicia el contador local de PIN incorrectos del DNIe (no pide el PIN).':
        'Shows, sets or resets the local counter of wrong DNIe PINs (it does not ask for the PIN).',
    'Añade una segunda firma en paralelo (otro firmante) a un .csig existente.':
        'Adds a second, parallel signature (another signer) to an existing .csig.',
    'Verifica un archivo de firma digital .csig.':
        'Verifies a .csig digital signature file.',
    'Inicia la interfaz gráfica web de Notary en el navegador.':
        'Starts the Notary web interface in the browser.',
    'Notary — Herramienta de firma electrónica CAdES-T con DNIe y sellos de tiempo RFC 3161.':
        'Notary — Electronic signature tool for CAdES-T with the DNIe and RFC 3161 timestamps.',
    'Comandos disponibles:':
        'Available commands:',
    'RUTA':
        'PATH',
    'Ruta al módulo PKCS#11 (.dll o .so). Si se omite, se intenta detectar automáticamente.':
        'Path to the PKCS#11 module (.dll or .so). If omitted, it is detected automatically.',
    'Ruta al archivo a firmar.':
        'Path to the file to sign.',
    'Formato: detached (separada), attached (con el contenido incluido) o pades (firma dentro de un PDF). Por defecto: detached.':
        'Format: detached (separate), attached (content included) or pades (signature inside a PDF). Default: detached.',
    'Direcciones de autoridades de sellado de tiempo RFC 3161, en orden de preferencia.':
        'RFC 3161 time-stamping authority URLs, in order of preference.',
    'ARCHIVO':
        'FILE',
    'Ruta del archivo de firma .csig. Por defecto: <archivo>.csig.':
        'Path of the .csig signature file. Default: <file>.csig.',
    'CLAVE_PEM':
        'PEM_KEY',
    'Ruta de la clave privada PEM para usar el firmante software de desarrollo.':
        'Path to the PEM private key, to use the development software signer.',
    'Ruta del certificado X.509 PEM asociado a la clave privada.':
        'Path to the PEM X.509 certificate that belongs to the private key.',
    'Solo desarrollo: firma sin sello de tiempo (CAdES-BES). No sirve como prueba de cuándo se firmó.':
        'Development only: sign without a timestamp (CAdES-BES). It does not prove when the signature was made.',
    'Ruta al módulo PKCS#11 para firmar con el DNIe. Si se omite, se intenta detectar automáticamente.':
        'Path to the PKCS#11 module to sign with the DNIe. If omitted, it is detected automatically.',
    'Incrusta en la firma la cadena de certificados y una respuesta OCSP (CAdES-LT) para verificarla años después y sin red.':
        'Embeds the certificate chain and an OCSP response in the signature (CAdES-LT) so it can be verified years later and offline.',
    'CERTIFICADO':
        'CERTIFICATE',
    'Certificados emisores (PEM o DER) para --ltv. Los que falten se descargan de la AIA del certificado.':
        "Issuer certificates (PEM or DER) for --ltv. Missing ones are downloaded from the certificate's AIA.",
    'Reinicia el contador a 0 (tras un PIN correcto fuera de notary o tras pasar por un PAD).':
        'Resets the counter to 0 (after a correct PIN outside notary or after visiting a PAD).',
    'Fija el contador a N fallos (0-3), si sabes cuántos se han gastado.':
        'Sets the counter to N failures (0-3), if you know how many have been used.',
    'Ruta al módulo PKCS#11.':
        'Path to the PKCS#11 module.',
    'Ruta del .csig al que se añade la firma.':
        'Path of the .csig the signature is added to.',
    'Documento firmado (el mismo que en la primera firma).':
        'Signed document (the same one as in the first signature).',
    'TSA, en orden de preferencia.':
        'TSA, in order of preference.',
    'Salida. Por defecto: <prueba>.multi.csig (no sobrescribe la original).':
        'Output. Default: <proof>.multi.csig (the original is not overwritten).',
    'Clave privada PEM del firmante software.':
        'PEM private key of the software signer.',
    'Certificado PEM del firmante software.':
        'PEM certificate of the software signer.',
    'Módulo PKCS#11 para firmar con el DNIe.':
        'PKCS#11 module to sign with the DNIe.',
    'Incrusta cadena y OCSP del nuevo firmante (CAdES-LT).':
        "Embeds the new signer's chain and OCSP response (CAdES-LT).",
    'Certificados emisores para --ltv.':
        'Issuer certificates for --ltv.',
    'Ruta del archivo .csig que contiene la firma.':
        'Path of the .csig file that contains the signature.',
    'Ruta del archivo original. Es obligatorio si la firma está separada (detached).':
        'Path of the original file. Required if the signature is detached.',
    'Rutas de certificados raíz de confianza, en formato PEM o DER.':
        'Paths of trusted root certificates, in PEM or DER format.',
    'FECHA_HORA':
        'DATE_TIME',
    'Instante de evaluación, en formato ISO 8601 y zona horaria UTC.':
        'Evaluation instant, in ISO 8601 format and UTC time zone.',
    'Dirección IP de escucha del servidor web (por defecto: 127.0.0.1).':
        'Listening IP address of the web server (default: 127.0.0.1).',
    'Puerto TCP del servidor (por defecto: 5000).':
        'TCP port of the server (default: 5000).',
    'No abrir automáticamente el navegador.':
        'Do not open the browser automatically.',
    'el certificado del firmante es autofirmado: no hay nada que validar':
        "the signer's certificate is self-signed: there is nothing to validate",
    "no se encuentra el emisor de '{subject}': indica sus certificados con --chain o comprueba la AIA del certificado":
        "the issuer of '{subject}' cannot be found: provide its certificates with --chain or check the certificate's AIA",
    'no se ha podido obtener una respuesta OCSP válida: {error}':
        'a valid OCSP response could not be obtained: {error}',
    'CERTIFICADO X.509':
        'X.509 CERTIFICATE',
    'CERTIFICADO DE FIRMA DIGITAL (CertFirmaDigital)':
        'DIGITAL SIGNATURE CERTIFICATE (CertFirmaDigital)',
    'FIRMA DIGITAL (según etiqueta)':
        'DIGITAL SIGNATURE (by label)',
    'AUTENTICACIÓN (según etiqueta)':
        'AUTHENTICATION (by label)',
    ' NOTARY INFO — Información de lectores y certificados PKCS#11':
        ' NOTARY INFO — PKCS#11 readers and certificates information',
    '[+] Ranuras PKCS#11 detectadas: {count}':
        '[+] PKCS#11 slots detected: {count}',
    'CERTIFICADO DE AUTENTICACIÓN (CertAutenticacion)':
        'AUTHENTICATION CERTIFICATE (CertAutenticacion)',
    '[+] Se ha cargado el módulo PKCS#11: {path}':
        '[+] PKCS#11 module loaded: {path}',
    '[-] No se han encontrado ranuras PKCS#11 disponibles. Comprueba que el lector está conectado o, con el móvil, que DNIe Remote está abierto y vinculado.':
        '[-] No PKCS#11 slots found. Check that the reader is connected or, when using a phone, that DNIe Remote is open and paired.',
    '    Conecta el lector USB o inicia y empareja DNIe Remote con el móvil.':
        '    Connect the USB reader or start and pair DNIe Remote with the phone.',
    '[!] El diagnóstico no se ha podido completar correctamente.':
        '[!] The diagnostic could not be completed correctly.',
    '[-] Error: {error}':
        '[-] Error: {error}',
    '[-] No se ha podido cargar la biblioteca PKCS#11 ({path}): {error}':
        '[-] The PKCS#11 library could not be loaded ({path}): {error}',
    '[-] No se ha podido consultar la lista de ranuras PKCS#11: {error}':
        '[-] The list of PKCS#11 slots could not be queried: {error}',
    '  Descripción del lector: {value}':
        '  Reader description: {value}',
    '  Fabricante         : {value}':
        '  Manufacturer       : {value}',
    '  Tarjeta insertada  : {value}':
        '  Card inserted      : {value}',
    '  Etiqueta del token : {value}':
        '  Token label        : {value}',
    '  Fabricante del token: {value}':
        '  Token manufacturer : {value}',
    '  Modelo del token   : {value}':
        '  Token model        : {value}',
    '  Número de serie    : {value}':
        '  Serial number      : {value}',
    '[!] No se ha detectado ningún DNIe conectado.':
        '[!] No DNIe connected was detected.',
    '--- Ranura {index} (ID: 0x{slot_id}) ---':
        '--- Slot {index} (ID: 0x{slot_id}) ---',
    '  [Estado de seguridad del PIN (flags PKCS#11)]:':
        '  [PIN security status (PKCS#11 flags)]:',
    'ACTIVO':
        'ACTIVE',
    'inactivo':
        'inactive',
    '  [-] No se ha podido inspeccionar la ranura {slot}: {error}':
        '  [-] Slot {slot} could not be inspected: {error}',
    '    [!] {flag}: ¡Atención! Solo queda un intento antes de que se bloquee el PIN.':
        '    [!] {flag}: Warning! Only one attempt is left before the PIN is locked.',
    '      Si usas el móvil como lector, comprueba que la aplicación esté activa y que el DNIe esté junto a la antena NFC.':
        '      If you use the phone as a reader, check that the app is active and that the DNIe is next to the NFC antenna.',
    '  [Certificados en la tarjeta: {count}]':
        '  [Certificates on the card: {count}]',
    '    (No se han encontrado certificados X.509.)':
        '    (No X.509 certificates found.)',
    'SÍ':
        'YES',
    'NO':
        'NO',
    '    [X] {flag}: El PIN está bloqueado. Acude a un Punto de Actualización del DNIe para desbloquearlo.':
        '    [X] {flag}: The PIN is locked. Go to a DNIe Update Point to unlock it.',
    '  [-] No se ha podido abrir una sesión con la tarjeta: {error}':
        '  [-] A session with the card could not be opened: {error}',
    '(Certificado #{index})':
        '(Certificate #{index})',
    '    Función / Rol      : {value}':
        '    Function / Role    : {value}',
    '    Titular            : {value}':
        '    Holder             : {value}',
    '    Emisor             : {value}':
        '    Issuer             : {value}',
    '    Número de Serie    : {value}':
        '    Serial number      : {value}',
    '    Válido desde (UTC) : {value}':
        '    Valid from (UTC)   : {value}',
    '    Válido hasta (UTC) : {value}':
        '    Valid until (UTC)  : {value}',
    '    Uso de clave       : {value}':
        '    Key usage          : {value}',
    '    Certificado #{index}: {label}':
        '    Certificate #{index}: {label}',
    '    [-] No se ha podido leer el certificado #{index}: {error}':
        '    [-] Certificate #{index} could not be read: {error}',
    'No especificado':
        'Not specified',
    'ningún certificado en la respuesta OCSP valida su firma':
        'no certificate in the OCSP response validates its signature',
    'estado de certificado OCSP desconocido ({status})':
        'unknown OCSP certificate status ({status})',
    'algoritmo de hash no especificado en la firma OCSP':
        'hash algorithm not specified in the OCSP signature',
    'la firma de la respuesta OCSP no coincide con el emisor y no incluye certificado delegado':
        'the OCSP response signature does not match the issuer and no delegated certificate is included',
    'el nonce de la respuesta OCSP no coincide con el de la petición':
        "the OCSP response nonce does not match the request's",
    'la respuesta OCSP es del futuro (thisUpdate {time})':
        'the OCSP response is from the future (thisUpdate {time})',
    'el servidor OCSP devolvió estado {status}':
        'the OCSP server returned status {status}',
    'el número de serie de la respuesta OCSP no coincide con el del certificado':
        "the serial number in the OCSP response does not match the certificate's",
    'algoritmo de hash en CertID OCSP no soportado ({algorithm})':
        'unsupported hash algorithm in the OCSP CertID ({algorithm})',
    'el CertID de la respuesta OCSP no corresponde al emisor del certificado':
        "the CertID in the OCSP response does not belong to the certificate's issuer",
    'el servidor OCSP informa de estado UNKNOWN para el certificado':
        'the OCSP server reports status UNKNOWN for the certificate',
    'desconocida':
        'unknown',
    'el certificado está REVOCADO (fecha de revocación: {date})':
        'the certificate is REVOKED (revocation date: {date})',
    'no se pudo verificar el estado OCSP: ':
        'the OCSP status could not be verified:',
    'el certificado no declara ninguna URL OCSP en su AIA':
        'the certificate declares no OCSP URL in its AIA',
    'tipo de clave pública del responder OCSP no soportado':
        'unsupported public key type of the OCSP responder',
    'la respuesta OCSP está caducada (nextUpdate {time}): podría ser una respuesta antigua repetida':
        'the OCSP response has expired (nextUpdate {time}): it could be an old response replayed',
    'la respuesta OCSP no indica nextUpdate y tiene más de 24 horas':
        'the OCSP response has no nextUpdate and is more than 24 hours old',
    'respuesta OCSP mal formada ({error})':
        'malformed OCSP response ({error})',
    'el certificado del responder OCSP delegado no tiene EKU id-kp-OCSPSigning':
        'the delegated OCSP responder certificate does not have the id-kp-OCSPSigning EKU',
    'el certificado del responder OCSP delegado no incluye ExtendedKeyUsage':
        'the delegated OCSP responder certificate does not include ExtendedKeyUsage',
    'no se puede leer el certificado del responder OCSP delegado ({error})':
        'the delegated OCSP responder certificate cannot be read ({error})',
    'la firma de la respuesta OCSP delegada no es válida':
        'the delegated OCSP response signature is not valid',
    'el archivo no es un PDF':
        'the file is not a PDF',
    'estructura de PDF no soportada (catálogo o página sin referencia)':
        'unsupported PDF structure (catalog or page without a reference)',
    'el PDF no tiene startxref':
        'the PDF has no startxref',
    'la firma ocupa {size} bytes y solo hay {reserve} reservados en el PDF':
        'the signature takes {size} bytes and only {reserve} are reserved in the PDF',
    'el PDF no contiene ninguna firma':
        'the PDF contains no signature',
    'el PDF tiene {count} bytes añadidos después de la última firma':
        'the PDF has {count} bytes appended after the last signature',
    'los PDF cifrados no están soportados':
        'encrypted PDFs are not supported',
    'PDF no válido o no soportado ({error})':
        'invalid or unsupported PDF ({error})',
    '/ByteRange de la firma fuera de los límites del archivo':
        'the signature /ByteRange is outside the file boundaries',
    'el hueco del /ByteRange no es el valor hexadecimal de /Contents':
        'the /ByteRange gap is not the hexadecimal value of /Contents',
    'el hueco del /ByteRange no corresponde a /Contents de la firma':
        "the /ByteRange gap does not match the signature's /Contents",
    '/Contents no contiene una firma CMS válida ({error})':
        '/Contents does not hold a valid CMS signature ({error})',
    'Fallos de PIN registrados por notary para este DNIe: {failed} de {maximum}':
        'PIN failures recorded by notary for this DNIe: {failed} of {maximum}',
    'Aviso: solo cuenta los intentos hechos con notary, no los de otros programas.':
        'Note: it only counts the attempts made with notary, not those of other programs.',
    '[!] --reset y --set son incompatibles.':
        '[!] --reset and --set cannot be combined.',
    '[!] --set debe estar entre 0 y {maximum}.':
        '[!] --set must be between 0 and {maximum}.',
    'notary se niega a pedir el PIN hasta que lo compruebes en un PAD y reinicies el contador.':
        'notary refuses to ask for the PIN until you check it at a PAD and reset the counter.',
    'notary se niega a pedir el PIN a partir de {limit} fallos seguidos.':
        'notary refuses to ask for the PIN after {limit} consecutive failures.',
    'el contador de PIN ({path}) tiene un formato inesperado':
        'the PIN counter ({path}) has an unexpected format',
    "Se han registrado {failed} PIN incorrectos seguidos con este DNIe: te quedan como mucho {remaining} intento(s) antes de bloquearlo. notary no pide el PIN para no arriesgar el bloqueo. Comprueba el PIN en un Punto de Actualización del DNIe (PAD). Si ya lo has cambiado o sabes que el contador está completo, ejecuta 'notary pin-guard --reset'.":
        "{failed} consecutive wrong PINs have been recorded for this DNIe: at most {remaining} attempt(s) are left before it locks. notary does not ask for the PIN so as not to risk locking it. Check the PIN at a DNIe Update Point (PAD). If you have already changed it or know the counter is full, run 'notary pin-guard --reset'.",
    '[!] No se ha detectado ningún DNIe.':
        '[!] No DNIe was detected.',
    "no se puede leer el contador de PIN ({path}): {error}. Por seguridad no se pide el PIN; si sabes cuántos intentos quedan, usa 'notary pin-guard --set N' para reconstruirlo.":
        "the PIN counter ({path}) cannot be read: {error}. For safety the PIN is not requested; if you know how many attempts are left, use 'notary pin-guard --set N' to rebuild it.",
    'Se han encontrado módulos PKCS#11, pero ninguno detecta un token presente.\nConecta el DNIe o inicia DNIe Remote y vuelve a intentarlo. Si el módulo está instalado en otra ruta, indícala con --module <ruta>.':
        'PKCS#11 modules were found, but none detects a present token.\\nConnect the DNIe or start DNIe Remote and try again. If the module is installed elsewhere, give its path with --module <path>.',
    'No se han encontrado módulos PKCS#11 en las rutas habituales.\nInstala OpenSC o DNIe Remote, o indica la ruta del módulo con --module <ruta>.':
        'No PKCS#11 modules were found in the usual locations.\\nInstall OpenSC or DNIe Remote, or give the module path with --module <path>.',
    'No se ha encontrado un módulo PKCS#11 en la ruta indicada: {path}':
        'No PKCS#11 module was found at the given path: {path}',
    '[1] Documento ..................... {file} ({size} bytes)':
        '[1] Document ...................... {file} ({size} bytes)',
    '[2] Formato ....................... {format}':
        '[2] Format ........................ {format}',
    '[3] Firmante ...................... {subject}':
        '[3] Signer ........................ {subject}',
    '[{step}] Escrito ....................... {path}':
        '[{step}] Written ....................... {path}',
    '[!] --no-timestamp y --tsa son incompatibles.':
        '[!] --no-timestamp and --tsa cannot be combined.',
    '[!] --key y --cert deben indicarse juntos.':
        '[!] --key and --cert must be given together.',
    '[!] --format pades no admite --ltv ni cosign: para añadir otro firmante, firma de nuevo el PDF ya firmado.':
        '[!] --format pades does not support --ltv or cosign: to add another signer, sign the already signed PDF again.',
    '[!] --ltv exige sello de tiempo: es incompatible con --no-timestamp.':
        '[!] --ltv requires a timestamp: it cannot be combined with --no-timestamp.',
    '[!] --chain solo tiene sentido junto con --ltv.':
        '[!] --chain only makes sense together with --ltv.',
    '[!] --module solo aplica a la firma con DNIe y no puede combinarse con --key/--cert.':
        '[!] --module only applies to signing with the DNIe and cannot be combined with --key/--cert.',
    '[4] Sello de tiempo ............... OMITIDO (--no-timestamp)':
        '[4] Timestamp ..................... SKIPPED (--no-timestamp)',
    '[4] Sello de tiempo ............... solicitando a la TSA':
        '[4] Timestamp ..................... requesting from the TSA',
    '[{step}] Evidencia LTV ................. cadena y OCSP del firmante tras el sello':
        '[{step}] LTV evidence .................. signer chain and OCSP after the timestamp',
    'PAdES-B-B (sin sello de tiempo)':
        'PAdES-B-B (no timestamp)',
    'CAdES-BES (sin sello de tiempo)':
        'CAdES-BES (no timestamp)',
    '[{step}] Resultado ..................... {result}':
        '[{step}] Result ........................ {result}',
    'la fecha /M del PDF':
        'the PDF /M date',
    '[!] AVISO: la única hora de este fichero es {declared}, una declaración del firmante. No es una prueba de cuándo se firmó.':
        '[!] WARNING: the only time in this file is {declared}, a declaration by the signer. It is not proof of when it was signed.',
    'CAdES-LT (sello + evidencia incrustada)':
        'CAdES-LT (timestamp + embedded evidence)',
    'PAdES-B-T (CAdES-T dentro del PDF)':
        'PAdES-B-T (CAdES-T inside the PDF)',
    '[!] No se puede preparar la firma: {error}':
        '[!] The signature cannot be prepared: {error}',
    '      sellado por {url}':
        '      timestamped by {url}',
    '[!] No se ha podido obtener el sello de tiempo: {error}':
        '[!] The timestamp could not be obtained: {error}',
    '[!] No se escribe ninguna firma sin sello.':
        '[!] No signature is written without a timestamp.',
    '[!] Error durante la firma: {error}':
        '[!] Error while signing: {error}',
    '[!] No se puede escribir {path}: {error}':
        '[!] {path} cannot be written: {error}',
    '[!] Interrumpido por el usuario. No se escribe ninguna firma.':
        '[!] Interrupted by the user. No signature is written.',
    'Introduce el PIN del DNIe: ':
        'Enter the DNIe PIN:',
    'El PIN del DNIe está bloqueado (CKF_USER_PIN_LOCKED). Acude a un Punto de Actualización del DNIe (PAD) para desbloquearlo.':
        'The DNIe PIN is locked (CKF_USER_PIN_LOCKED). Go to a DNIe Update Point (PAD) to unlock it.',
    'Seguridad del PIN: CKF_USER_PIN_FINAL_TRY está activo (solo queda 1 intento antes de bloquear el DNIe). Se aborta la operación para proteger la tarjeta.':
        'PIN safety: CKF_USER_PIN_FINAL_TRY is active (only 1 attempt left before the DNIe locks). The operation is aborted to protect the card.',
    'El resumen SHA-256 debe tener exactamente 32 bytes.':
        'The SHA-256 digest must be exactly 32 bytes.',
    'No se ha encontrado ningún certificado de firma (content_commitment / CertFirmaDigital) en el DNIe.':
        'No signing certificate (content_commitment / CertFirmaDigital) was found on the DNIe.',
    'No se ha encontrado la clave privada de firma (KprivFirmaDigital) en el DNIe.':
        'The signing private key (KprivFirmaDigital) was not found on the DNIe.',
    '[+] Firma generada por el chip del DNIe y comprobada con su certificado.':
        '[+] Signature generated by the DNIe chip and checked against its certificate.',
    'No se ha detectado ningún DNIe presente en el lector PKCS#11.':
        'No DNIe is present in the PKCS#11 reader.',
    'No se han encontrado certificados X.509 en el DNIe.':
        'No X.509 certificates were found on the DNIe.',
    '[*] Este DNIe pide el PIN fuera del terminal (ventana del módulo, teclado del lector o móvil). Introdúcelo allí.':
        '[*] This DNIe asks for the PIN outside the terminal (module window, reader keypad or phone). Enter it there.',
    '[*] Calculando firma en el chip del DNIe (KprivFirmaDigital)...':
        '[*] Computing the signature on the DNIe chip (KprivFirmaDigital)...',
    'No se ha introducido ningún PIN. Operación cancelada sin tocar la tarjeta.':
        'No PIN was entered. Operation cancelled without touching the card.',
    '[*] Conectando con el DNIe y verificando PIN...':
        '[*] Connecting to the DNIe and verifying the PIN...',
    '    Si se queda aquí parado, mira si hay una ventana (quizá detrás de otras) o una petición en el móvil esperando el PIN.\n    Cortar con Ctrl+C cuenta como un intento de PIN.':
        '    If it hangs here, look for a window (maybe behind others) or a request on the phone waiting for the PIN.\\n    Stopping with Ctrl+C counts as a PIN attempt.',
    '[+] PIN aceptado por el DNIe.':
        '[+] PIN accepted by the DNIe.',
    ' Fallos seguidos registrados: {failed} de {maximum}; no pruebes más PIN antes de comprobarlo en un PAD.':
        ' Consecutive failures recorded: {failed} of {maximum}; do not try more PINs before checking it at a PAD.',
    "[!] Verificación del PIN interrumpida. No se sabe si la tarjeta descontó un intento, así que se cuenta como gastado ({failed} de {maximum}). Si sabes que no, ajusta el contador con 'notary pin-guard --set N'.":
        "[!] PIN verification interrupted. It is not known whether the card deducted an attempt, so it is counted as spent ({failed} of {maximum}). If you know it did not, adjust the counter with 'notary pin-guard --set N'.",
    'Fallo de autenticación o comunicación en el DNIe ({error}). No se reintenta automáticamente para evitar bloquear la tarjeta.':
        'Authentication or communication failure with the DNIe ({error}). It is not retried automatically to avoid locking the card.',
    'La clave privada debe ser RSA.':
        'The private key must be RSA.',
    'La clave privada y el certificado no corresponden.':
        'The private key and the certificate do not match.',
    'ninguna TSA ha dado un sello: ':
        'no TSA gave a timestamp:',
    "la TSA ha respondido con estado '{status}'":
        "the TSA responded with status '{status}'",
    'el sello usa {algorithm}, no sha256':
        'the timestamp uses {algorithm}, not sha256',
    'el sello no corresponde al valor de firma enviado':
        'the timestamp does not match the signature value sent',
    'el nonce de la respuesta no coincide con el enviado':
        'the response nonce does not match the one sent',
    'respuesta de la TSA mal formada ({error})':
        'malformed TSA response ({error})',
    '      {url}: fallo ({error})':
        '      {url}: failed ({error})',
    'combinación de clave y algoritmo de firma no soportada ({algorithm})':
        'unsupported key and signature algorithm combination ({algorithm})',
    'firmantes':
        'signers',
    'PAdES ({sub_filter}), firma CMS detached en PDF':
        'PAdES ({sub_filter}), detached CMS signature in PDF',
    'firmas PDF':
        'PDF signatures',
    'CAdES {mode}, {count} firmante(s)':
        'CAdES {mode}, {count} signer(s)',
    '[1] Formato ....................... {format}':
        '[1] Format ........................ {format}',
    '[2] Resumen del documento ......... {digest} coincide con messageDigest (OK)':
        '[2] Document digest ............... {digest} matches messageDigest (OK)',
    '      signingCertificateV2 ........ Coincide con el certificado (OK)':
        '      signingCertificateV2 ........ Matches the certificate (OK)',
    '[4] Firma matemática .............. {algorithm} (OK)':
        '[4] Mathematical signature ........ {algorithm} (OK)',
    'los archivos indicados en --trust no contienen ningún certificado':
        'the files given in --trust contain no certificate',
    'no se ha configurado ningún certificado raíz con --trust para validar al {role}':
        'no root certificate has been configured with --trust to validate the {role}',
    'el archivo de firma está vacío':
        'the signature file is empty',
    'encapContentInfo no es id-data ({content_type})':
        'encapContentInfo is not id-data ({content_type})',
    'el contenido encapsulado en la firma attached no es válido':
        'the content encapsulated in the attached signature is not valid',
    'SignerInfo no contiene atributos firmados (signedAttrs)':
        'SignerInfo contains no signed attributes (signedAttrs)',
    'falta el atributo firmado signingCertificateV2 (RFC 5035)':
        'the signed attribute signingCertificateV2 is missing (RFC 5035)',
    'no se pudo codificar signedAttrs como SET OF (0x31)':
        'signedAttrs could not be encoded as SET OF (0x31)',
    'algoritmo de resumen no soportado: {algorithm}':
        'unsupported digest algorithm: {algorithm}',
    'falta el atributo firmado contentType':
        'the signed attribute contentType is missing',
    'contentType firmado inesperado: {content_type}':
        'unexpected signed contentType: {content_type}',
    'falta el atributo firmado messageDigest':
        'the signed attribute messageDigest is missing',
    'el resumen del documento no coincide con messageDigest (documento modificado)':
        'the document digest does not match messageDigest (document modified)',
    'el certificado del firmante no se encuentra dentro del archivo .csig':
        "the signer's certificate is not inside the .csig file",
    'hay múltiples atributos signatureTimeStampToken':
        'there are multiple signatureTimeStampToken attributes',
    "el certificado de la TSA '{name}' no tiene ExtendedKeyUsage timeStamping (1.3.6.1.5.5.7.3.8)":
        "the TSA certificate '{name}' does not have ExtendedKeyUsage timeStamping (1.3.6.1.5.5.7.3.8)",
    "el ExtendedKeyUsage del certificado de la TSA '{name}' no es crítico (RFC 3161, 2.3)":
        "the ExtendedKeyUsage of the TSA certificate '{name}' is not critical (RFC 3161, 2.3)",
    'algoritmo de hash no soportado en el sello de tiempo: {algorithm}':
        'unsupported hash algorithm in the timestamp: {algorithm}',
    'el imprint del sello de tiempo no coincide con el hash del valor de firma':
        'the timestamp imprint does not match the hash of the signature value',
    'el token de la TSA no contiene exactamente 1 SignerInfo':
        'the TSA token does not contain exactly 1 SignerInfo',
    'el certificado firmante de la TSA no está incluido en el token ni en --trust':
        'the TSA signing certificate is included neither in the token nor in --trust',
    'algoritmo de resumen de la TSA no soportado: {algorithm}':
        'unsupported TSA digest algorithm: {algorithm}',
    'contentType firmado del token TSA no es id-ct-TSTInfo':
        'the signed contentType of the TSA token is not id-ct-TSTInfo',
    'falta messageDigest en los atributos firmados de la TSA':
        'messageDigest is missing from the TSA signed attributes',
    'messageDigest del token TSA no coincide con el TSTInfo':
        'the TSA token messageDigest does not match the TSTInfo',
    '=== Firmante {index} de {count} ===':
        '=== Signer {index} of {count} ===',
    ' [adbe.pkcs7: sin signingCertificate, no se comprueba ese vínculo]':
        ' [adbe.pkcs7: no signingCertificate, that link is not checked]',
    '[5] Cadena de certificación ....... {chain} (OK)':
        '[5] Certification chain ........... {chain} (OK)',
    '[7] Validez temporal .............. Certificado vigente en {source} (OK)':
        '[7] Temporal validity ............. Certificate valid at {source} (OK)',
    '[9] signingTime (declarada) ....... {time}':
        '[9] signingTime (declared) ........ {time}',
    'firmado por {signer}, no más tarde de {time}':
        'signed by {signer}, no later than {time}',
    'firmado por {signer} (AVISO: archivo sin sello de tiempo; la única fecha que contiene es una declaración del firmante)':
        'signed by {signer} (WARNING: file without a timestamp; the only date it contains is a declaration by the signer)',
    "formato de fecha --at no válido ('{value}'); usa ISO 8601, p. ej. 2026-11-03T10:42:07Z":
        "invalid --at date format ('{value}'); use ISO 8601, e.g. 2026-11-03T10:42:07Z",
    "la firma del certificado '{child}' no es válida para su emisor '{issuer}'":
        "the signature of certificate '{child}' is not valid for its issuer '{issuer}'",
    "no se pudo verificar la firma del certificado '{child}' ({error})":
        "the signature of certificate '{child}' could not be verified ({error})",
    "la cadena del {role} termina en '{name}', que no está incluido en --trust":
        "the {role} chain ends at '{name}', which is not included in --trust",
    "no se encuentra el certificado emisor de '{name}' hasta un ancla de --trust (cadena del {role} incompleta o no confiable)":
        "the issuer certificate of '{name}' cannot be found up to a --trust anchor ({role} chain incomplete or untrusted)",
    "el emisor '{name}' no tiene BasicConstraints CA=TRUE":
        "the issuer '{name}' does not have BasicConstraints CA=TRUE",
    "el certificado ({role}) '{name}' aún no era válido en {time} (válido desde {start})":
        "the certificate ({role}) '{name}' was not yet valid at {time} (valid from {start})",
    "el certificado ({role}) '{name}' estaba caducado en {time} (caducó el {end})":
        "the certificate ({role}) '{name}' had expired at {time} (expired on {end})",
    'contentType externo inesperado: {content_type}':
        'unexpected outer contentType: {content_type}',
    'el archivo CMS no contiene ningún SignerInfo':
        'the CMS file contains no SignerInfo',
    'archivo .csig mal formado ({error})':
        'malformed .csig file ({error})',
    'la firma de un PDF debe ser detached':
        'a PDF signature must be detached',
    'la firma es detached y requiere indicar el archivo original con --content':
        'the signature is detached and requires the original file to be given with --content',
    'el archivo indicado en --content no coincide con el contenido adjunto en la firma':
        'the file given in --content does not match the content attached to the signature',
    'atributo firmado duplicado: {name}':
        'duplicate signed attribute: {name}',
    'el atributo firmado {name} está vacío':
        'the signed attribute {name} is empty',
    'signingCertificateV2 no contiene ningún ESSCertIDv2':
        'signingCertificateV2 contains no ESSCertIDv2',
    'algoritmo de hash no soportado en signingCertificateV2: {algorithm}':
        'unsupported hash algorithm in signingCertificateV2: {algorithm}',
    'el hash en signingCertificateV2 no coincide con el certificado del firmante':
        "the hash in signingCertificateV2 does not match the signer's certificate",
    'signingCertificate no contiene ningún ESSCertID':
        'signingCertificate contains no ESSCertID',
    'el hash en signingCertificate no coincide con el certificado del firmante':
        "the hash in signingCertificate does not match the signer's certificate",
    'la firma matemática no es válida para los atributos firmados y el certificado':
        'the mathematical signature is not valid for the signed attributes and the certificate',
    'error al verificar la firma matemática ({error})':
        'error verifying the mathematical signature ({error})',
    'el token de sello de tiempo no es CMS SignedData':
        'the timestamp token is not CMS SignedData',
    'el contenido del token TSA no es TSTInfo ({content_type})':
        'the TSA token content is not TSTInfo ({content_type})',
    'token de sello de tiempo mal formado ({error})':
        'malformed timestamp token ({error})',
    'el sello de tiempo se calculó sobre el documento en lugar de sobre el valor de firma':
        'the timestamp was computed over the document instead of over the signature value',
    'certificado de la TSA: {error}':
        'TSA certificate: {error}',
    'NO CONSULTABLE ({error})':
        'NOT QUERYABLE ({error})',
    'la respuesta OCSP incrustada es anterior al sello de tiempo ({produced} < {stamped}): no demuestra que el certificado siguiera vigente cuando se selló':
        'the embedded OCSP response predates the timestamp ({produced} < {stamped}): it does not prove the certificate was still valid when it was timestamped',
    'archivo de firma mal formado o ilegible ({error})':
        'malformed or unreadable signature file ({error})',
    'no se puede leer el archivo de firma ({error})':
        'the signature file cannot be read ({error})',
    'VEREDICTO':
        'VERDICT',
    'VEREDICTO FINAL':
        'FINAL VERDICT',
    '=== Firma PDF {index} de {count} ===':
        '=== PDF signature {index} of {count} ===',
    '[6] Sello de tiempo (TSA) ......... {name}, {time}':
        '[6] Timestamp (TSA) ............... {name}, {time}',
    '      Imprint {algorithm}(firma) ...... Coincide (OK)':
        '      Imprint {algorithm}(signature)  Matches (OK)',
    '      Cadena de la TSA ............ {chain} (OK)':
        '      TSA chain ................... {chain} (OK)',
    '[6] Sello de tiempo (TSA) ......... NO INCLUIDO (CAdES-BES: solo hora declarada)':
        '[6] Timestamp (TSA) ............... NOT INCLUDED (CAdES-BES: declared time only)',
    'hora TSA ({time})':
        'TSA time ({time})',
    'hora actual UTC ({time})':
        'current UTC time ({time})',
    '[8] Estado de revocación (OCSP) ... {status} (incrustada en la firma, LTV; verificada sin red) (OK)':
        '[8] Revocation status (OCSP) ...... {status} (embedded in the signature, LTV; verified offline) (OK)',
    "no se puede leer el certificado de confianza '{path}' ({error})":
        "the trusted certificate '{path}' cannot be read ({error})",
    "el archivo --trust '{path}' no contiene un certificado válido ({error})":
        "the --trust file '{path}' does not contain a valid certificate ({error})",
    "la raíz '{name}' no tiene BasicConstraints CA=TRUE":
        "the root '{name}' does not have BasicConstraints CA=TRUE",
    'no se puede leer --content ({error})':
        '--content cannot be read ({error})',
    'el atributo signatureTimeStampToken está vacío':
        'the signatureTimeStampToken attribute is empty',
    'respuesta OCSP incrustada: {error}':
        'embedded OCSP response: {error}',
    'sin SubFilter':
        'no SubFilter',
    '      Revocación de la TSA ........ No aplica (sin URL OCSP en AIA)':
        '      TSA revocation .............. Not applicable (no OCSP URL in AIA)',
    '      Revocación de la TSA ........ {status}':
        '      TSA revocation .............. {status}',
    '[8] Estado de revocación (OCSP) ... {status} ({url}) (OK)':
        '[8] Revocation status (OCSP) ...... {status} ({url}) (OK)',
    '[8] Estado de revocación (OCSP) ... No aplica (sin URL OCSP en AIA)':
        '[8] Revocation status (OCSP) ...... Not applicable (no OCSP URL in AIA)',
    ' NOTARY WEB — Interfaz gráfica iniciada en {url}':
        ' NOTARY WEB — Graphical interface started at {url}',
    ' Pulsa Ctrl+C para detener el servidor.':
        ' Press Ctrl+C to stop the server.',
    'El enlace de descarga no existe o ha caducado.':
        'The download link does not exist or has expired.',
    'Servidor detenido.':
        'Server stopped.',
    '[!] Error iniciando servidor web: {error}':
        '[!] Error starting the web server: {error}',
    'No se ha proporcionado el archivo de firma (.csig o PDF).':
        'No signature file (.csig or PDF) was provided.',
    'Nombre de archivo de firma no válido.':
        'Invalid signature file name.',
    'No se ha adjuntado el documento para firmar.':
        'No document to sign was attached.',
    'Nombre de documento no válido.':
        'Invalid document name.',
    'Debes adjuntar la firma previa (.csig) y el documento original.':
        'You must attach the previous signature (.csig) and the original document.',
    'Ficheros no válidos.':
        'Invalid files.',
    'Error generando la firma.':
        'Error generating the signature.',
    'Error generando la co-firma.':
        'Error generating the co-signature.',
    'Faltan la clave privada (.key) o el certificado (.crt).':
        'The private key (.key) or the certificate (.crt) is missing.',
    'Ficheros de clave o certificado no válidos.':
        'Invalid key or certificate files.',
    'Tipo de firmante desconocido: {signer_type}':
        'Unknown signer type: {signer_type}',
    'No se han detectado lectores de tarjetas PKCS#11 conectados.':
        'No connected PKCS#11 card readers were detected.',
    'Contador de fallos de PIN reiniciado a 0.':
        'PIN failure counter reset to 0.',
    'No se pudo generar la firma digital.':
        'The digital signature could not be generated.',
    'No se pudo generar la co-firma.':
        'The co-signature could not be generated.',
    'Módulo PKCS#11 no encontrado: {error}':
        'PKCS#11 module not found: {error}',
    'No se pudo cargar la biblioteca PKCS#11 ({path}): {error}':
        'The PKCS#11 library could not be loaded ({path}): {error}',
    'No se pudo consultar las ranuras PKCS#11: {error}':
        'The PKCS#11 slots could not be queried: {error}',
    'Contador fijado a {value} fallos.':
        'Counter set to {value} failures.',
    '[!] Error inesperado en firma: {error}':
        '[!] Unexpected error while signing: {error}',
    '[!] Error inesperado en co-firma: {error}':
        '[!] Unexpected error while co-signing: {error}',
    'Error inspeccionando ranura: {error}':
        'Error inspecting slot: {error}',
    'Error leyendo certificados: {error}':
        'Error reading certificates: {error}',
    'Host no permitido.':
        'Host not allowed.',
    'Falta el token de sesión o no es válido.':
        'The session token is missing or invalid.',
    'La URL de la TSA debe ser http(s).':
        'The TSA URL must be http(s).',
    'No se puede resolver la TSA {url}.':
        'The TSA {url} cannot be resolved.',
    'La TSA {url} apunta a una dirección no pública.':
        'The TSA {url} points to a non-public address.',
    '--set debe estar entre 0 y {maximum}.':
        '--set must be between 0 and {maximum}.',
    'el certificado del firmante es de una CA, no de un usuario final':
        'the signer certificate belongs to a CA, not to an end user',
    'el certificado del firmante no permite firmar (KeyUsage: {usage})':
        'the signer certificate does not allow signing (KeyUsage: {usage})',
    'Imprime el resultado como JSON (el código de salida no cambia).':
        'Print the result as JSON (the exit code does not change).',
    "el certificado '{name}' usa nameConstraints, que notary no evalúa":
        "the certificate '{name}' uses nameConstraints, which notary does not evaluate",
    "la cadena supera el pathLenConstraint ({limit}) de '{name}'":
        "the chain exceeds the pathLenConstraint ({limit}) of '{name}'",
    "revocación de '{name}': {error}":
        "revocation of '{name}': {error}",
    '      Revocación de la CA ......... {name}: {status}':
        '      CA revocation ............... {name}: {status}',
    'hay firmas en objetos comprimidos, que no están soportadas':
        'there are signatures inside compressed objects, which are not supported',
    '      Cobertura ................... la firma {index} cubre solo los primeros {size} bytes: hay revisiones posteriores':
        '      Coverage .................... signature {index} covers only the first {size} bytes: later revisions exist',
}
