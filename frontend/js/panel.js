"use strict";

const $ = (id) => document.getElementById(id);
let seleccionada = null;

async function iniciar() {
  if (!(await API.refrescar())) {
    window.location.replace("acceso.html");
    return;
  }
  if (API.sesion().rol !== "gestor") {
    window.location.replace("admin.html");
    return;
  }
  const yo = await API.json("/api/auth/yo");
  $("usuario").textContent = yo.email;
  await cargarLista();
}

async function cargarLista() {
  const filtro = $("filtro").value;
  const ruta = "/api/reports/denuncias" + (filtro ? "?estado=" + encodeURIComponent(filtro) : "");
  try {
    const denuncias = await API.json(ruta);
    const lista = $("lista");
    UI.limpiar(lista);
    if (!denuncias.length) lista.append(UI.el("div", "text-body-secondary p-2", "No hay denuncias."));
    for (const d of denuncias) {
      const boton = UI.el("button", "list-group-item list-group-item-action");
      boton.type = "button";
      if (d.id === seleccionada) boton.classList.add("active");
      const fila = UI.el("div", "d-flex justify-content-between gap-2");
      fila.append(UI.el("span", "fw-semibold text-truncate", d.titulo), UI.insignia(d.estado));
      boton.append(fila, UI.el("div", "small text-body-secondary", UI.fecha(d.fecha_recepcion)));
      boton.addEventListener("click", () => abrir(d.id));
      lista.append(boton);
    }
  } catch (e) {
    UI.aviso($("avisoGeneral"), e.message);
  }
}

async function abrir(id) {
  seleccionada = id;
  UI.limpiar($("avisoGeneral"));
  try {
    const d = await API.json("/api/reports/denuncias/" + encodeURIComponent(id));
    $("titulo").textContent = d.titulo;
    $("estado").replaceChildren(UI.insignia(d.estado));
    $("categoria").textContent = d.categoria;
    $("fecha").textContent = UI.fecha(d.fecha_recepcion);
    $("descripcion").textContent = d.descripcion;
    $("huella").textContent = d.huella;
    $("nuevoEstado").value = d.estado;
    UI.mensajes($("mensajes"), d.mensajes);
    $("vacio").classList.add("d-none");
    $("detalle").classList.remove("d-none");
    await cargarAdjuntos(id);
    await cargarLista();
  } catch (e) {
    UI.aviso($("avisoGeneral"), e.message);
  }
}

async function cargarAdjuntos(id) {
  const ul = $("adjuntos");
  UI.limpiar(ul);
  const adjuntos = await API.json("/api/files/denuncia/" + encodeURIComponent(id));
  if (!adjuntos.length) ul.append(UI.el("li", "text-body-secondary", "Sin adjuntos."));
  for (const a of adjuntos) {
    const li = UI.el("li", "d-flex flex-wrap justify-content-between align-items-center gap-2 mb-1");
    const boton = UI.el("button", "btn btn-sm btn-outline-secondary", "Descargar");
    boton.type = "button";
    boton.addEventListener("click", () => descargar(a));
    li.append(UI.el("span", "", a.nombre + " (" + UI.tamano(a.tamano_bytes) + ")"), boton);
    ul.append(li);
  }
}

// La descarga se hace con fetch para enviar el token; el fichero llega siempre como adjunto.
async function descargar(adjunto) {
  try {
    const resp = await API.peticion("/api/files/" + encodeURIComponent(adjunto.id) + "/descarga");
    if (!resp.ok) throw new Error("No se ha podido descargar (" + resp.status + ")");
    const url = URL.createObjectURL(await resp.blob());
    const enlace = UI.el("a");
    enlace.href = url;
    enlace.download = adjunto.nombre;
    enlace.click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  } catch (e) {
    UI.aviso($("avisoAdjuntos"), e.message);
  }
}

$("formEstado").addEventListener("submit", async (e) => {
  e.preventDefault();
  UI.ocupado($("guardarEstado"), true, "Guardando...");
  try {
    await API.json("/api/reports/denuncias/" + encodeURIComponent(seleccionada), {
      method: "PATCH",
      json: { estado: $("nuevoEstado").value },
    });
    UI.aviso($("avisoEstado"), "Estado actualizado.", "success");
    await abrir(seleccionada);
  } catch (error) {
    UI.aviso($("avisoEstado"), error.message);
  } finally {
    UI.ocupado($("guardarEstado"), false);
  }
});

$("formMensaje").addEventListener("submit", async (e) => {
  e.preventDefault();
  UI.ocupado($("enviarMensaje"), true, "Enviando...");
  try {
    await API.json("/api/reports/denuncias/" + encodeURIComponent(seleccionada) + "/mensajes", {
      method: "POST",
      json: { texto: $("texto").value.trim() },
    });
    $("texto").value = "";
    await abrir(seleccionada);
  } catch (error) {
    UI.aviso($("avisoMensaje"), error.message);
  } finally {
    UI.ocupado($("enviarMensaje"), false);
  }
});

$("filtro").addEventListener("change", cargarLista);
$("salir").addEventListener("click", async () => {
  await API.cerrarSesion();
  window.location.replace("acceso.html");
});

iniciar();
