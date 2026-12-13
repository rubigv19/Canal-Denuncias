// Cliente de la API. Consumo asíncrono con fetch y async/await.
// El access token solo se guarda en memoria (nunca en localStorage) para que un XSS
// no pueda robarlo de forma persistente. La sesión se recupera con el refresh token,
// que va en una cookie HttpOnly que JavaScript no puede leer.
"use strict";

const API = (() => {
  let accessToken = null;
  let datosSesion = null;

  async function refrescar() {
    const resp = await fetch("/api/auth/refresh", { method: "POST", credentials: "same-origin" });
    if (!resp.ok) {
      accessToken = null;
      datosSesion = null;
      return false;
    }
    datosSesion = await resp.json();
    accessToken = datosSesion.access_token;
    return true;
  }

  async function peticion(ruta, opciones = {}, reintentar = true) {
    const cabeceras = new Headers(opciones.headers || {});
    if (accessToken) cabeceras.set("Authorization", "Bearer " + accessToken);
    const config = { method: opciones.method || "GET", headers: cabeceras, credentials: "same-origin" };
    if (opciones.json !== undefined) {
      cabeceras.set("Content-Type", "application/json");
      config.body = JSON.stringify(opciones.json);
    } else if (opciones.body !== undefined) {
      config.body = opciones.body;
    }
    const resp = await fetch(ruta, config);
    // Si el access token ha caducado se renueva una vez y se repite la petición.
    if (resp.status === 401 && reintentar && accessToken) {
      if (await refrescar()) return peticion(ruta, opciones, false);
    }
    return resp;
  }

  async function json(ruta, opciones = {}) {
    const resp = await peticion(ruta, opciones);
    let datos = null;
    try {
      datos = await resp.json();
    } catch (_) {
      datos = null;
    }
    if (!resp.ok) {
      const error = new Error(mensajeDeError(resp.status, datos));
      error.estado = resp.status;
      error.datos = datos;
      throw error;
    }
    return datos;
  }

  function mensajeDeError(estado, datos) {
    if (estado === 429) return "Demasiadas peticiones. Espere un momento y vuelva a intentarlo.";
    if (datos && typeof datos.detail === "string") {
      if (datos.errores && datos.errores.length) {
        return datos.detail + ": " + datos.errores.map((e) => e.campo + " (" + e.error + ")").join(", ");
      }
      return datos.detail;
    }
    return "Error inesperado (" + estado + ")";
  }

  function guardarSesion(datos) {
    datosSesion = datos;
    accessToken = datos.access_token;
  }

  async function cerrarSesion() {
    await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
    accessToken = null;
    datosSesion = null;
  }

  return { refrescar, peticion, json, guardarSesion, cerrarSesion, sesion: () => datosSesion };
})();

// Utilidades de interfaz: todo el texto se inserta con textContent, nunca con innerHTML (I5).
const UI = {
  el(etiqueta, clases, texto) {
    const e = document.createElement(etiqueta);
    if (clases) e.className = clases;
    if (texto !== undefined && texto !== null) e.textContent = texto;
    return e;
  },
  aviso(contenedor, texto, tipo = "danger") {
    contenedor.replaceChildren(UI.el("div", "alert alert-" + tipo, texto));
  },
  limpiar(contenedor) {
    contenedor.replaceChildren();
  },
  ocupado(boton, ocupado, textoOcupado) {
    if (ocupado) {
      boton.dataset.textoOriginal = boton.textContent;
      boton.textContent = textoOcupado || "Procesando...";
      boton.disabled = true;
    } else {
      boton.textContent = boton.dataset.textoOriginal || boton.textContent;
      boton.disabled = false;
    }
  },
  ESTADOS: {
    recibida: "Recibida",
    en_investigacion: "En investigación",
    resuelta: "Resuelta",
    archivada: "Archivada",
  },
  insignia(estado) {
    const colores = { recibida: "secondary", en_investigacion: "warning", resuelta: "success", archivada: "dark" };
    return UI.el("span", "badge text-bg-" + (colores[estado] || "secondary"), UI.ESTADOS[estado] || estado);
  },
  fecha(iso) {
    const [a, m, d] = iso.slice(0, 10).split("-");
    return d + "/" + m + "/" + a;
  },
  tamano(bytes) {
    return bytes < 1024 * 1024 ? Math.round(bytes / 1024) + " KB" : (bytes / 1024 / 1024).toFixed(1) + " MB";
  },
  mensajes(contenedor, lista) {
    UI.limpiar(contenedor);
    if (!lista.length) {
      contenedor.append(UI.el("p", "text-body-secondary mb-0", "Todavía no hay mensajes."));
      return;
    }
    for (const m of lista) {
      const caja = UI.el("div", "mensaje mensaje-" + m.autor);
      caja.append(
        UI.el("div", "small text-body-secondary", (m.autor === "gestor" ? "Gestor" : "Informante") + " · " + UI.fecha(m.fecha)),
        UI.el("div", "mensaje-texto", m.texto)
      );
      contenedor.append(caja);
    }
  },
};
