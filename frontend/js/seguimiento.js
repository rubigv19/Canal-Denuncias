"use strict";

// El código se guarda solo en una variable mientras la página está abierta.
// No va en la URL (quedaría en el historial) ni en localStorage.
let codigoActual = null;

const $ = (id) => document.getElementById(id);

async function cargar() {
  const d = await API.json("/api/reports/seguimiento", { method: "POST", json: { codigo: codigoActual } });
  $("titulo").textContent = d.titulo;
  $("estado").replaceChildren(UI.insignia(d.estado));
  $("categoria").textContent = d.categoria;
  $("fecha").textContent = UI.fecha(d.fecha_recepcion);
  $("descripcion").textContent = d.descripcion;
  $("huella").textContent = d.huella;
  UI.mensajes($("mensajes"), d.mensajes);
  const cerrada = d.estado === "resuelta" || d.estado === "archivada";
  $("formMensaje").classList.toggle("d-none", cerrada);
  $("formAdjunto").classList.toggle("d-none", cerrada);
  await cargarAdjuntos();
  $("detalle").classList.remove("d-none");
}

async function cargarAdjuntos() {
  const lista = await API.json("/api/files/informante/lista", { method: "POST", json: { codigo: codigoActual } });
  const ul = $("adjuntos");
  UI.limpiar(ul);
  if (!lista.length) ul.append(UI.el("li", "text-body-secondary", "Sin adjuntos."));
  for (const a of lista) ul.append(UI.el("li", "", a.nombre + " (" + UI.tamano(a.tamano_bytes) + ")"));
}

$("formCodigo").addEventListener("submit", async (e) => {
  e.preventDefault();
  UI.limpiar($("avisoCodigo"));
  UI.ocupado($("consultar"), true, "Consultando...");
  codigoActual = $("codigo").value.trim();
  try {
    await cargar();
  } catch (error) {
    $("detalle").classList.add("d-none");
    UI.aviso($("avisoCodigo"), error.message);
  } finally {
    UI.ocupado($("consultar"), false);
  }
});

$("formMensaje").addEventListener("submit", async (e) => {
  e.preventDefault();
  UI.ocupado($("enviarMensaje"), true, "Enviando...");
  try {
    await API.json("/api/reports/seguimiento/mensajes", {
      method: "POST",
      json: { codigo: codigoActual, texto: $("texto").value.trim() },
    });
    $("texto").value = "";
    UI.aviso($("avisoMensaje"), "Mensaje enviado.", "success");
    await cargar();
  } catch (error) {
    UI.aviso($("avisoMensaje"), error.message);
  } finally {
    UI.ocupado($("enviarMensaje"), false);
  }
});

$("formAdjunto").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fichero = $("fichero").files[0];
  if (!fichero) return;
  const datos = new FormData();
  datos.append("codigo", codigoActual);
  datos.append("fichero", fichero);
  UI.ocupado($("subir"), true, "Subiendo...");
  try {
    await API.json("/api/files/informante", { method: "POST", body: datos });
    $("fichero").value = "";
    UI.aviso($("avisoAdjunto"), "Adjunto añadido. Se han eliminado sus metadatos.", "success");
    await cargarAdjuntos();
  } catch (error) {
    UI.aviso($("avisoAdjunto"), error.message);
  } finally {
    UI.ocupado($("subir"), false);
  }
});
