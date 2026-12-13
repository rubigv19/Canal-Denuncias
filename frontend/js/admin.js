"use strict";

const $ = (id) => document.getElementById(id);
let categorias = [];

async function iniciar() {
  if (!(await API.refrescar())) {
    window.location.replace("acceso.html");
    return;
  }
  const sesion = API.sesion();
  if (sesion.rol !== "admin") {
    window.location.replace("panel.html");
    return;
  }
  const yo = await API.json("/api/auth/yo");
  $("usuario").textContent = yo.email;
  if (sesion.debe_configurar_mfa) {
    $("seccionMfa").classList.remove("d-none");
    return;
  }
  $("contenido").classList.remove("d-none");
  await Promise.all([cargarCategorias(), cargarAuditoria()]);
  await cargarUsuarios();
}

// ------------------------------------------------------------------ MFA

$("generarMfa").addEventListener("click", async () => {
  try {
    const datos = await API.json("/api/auth/mfa/configurar", { method: "POST" });
    $("secretoMfa").textContent = datos.secreto;
    $("uriMfa").textContent = datos.uri;
    $("datosMfa").classList.remove("d-none");
    $("generarMfa").classList.add("d-none");
  } catch (e) {
    UI.aviso($("avisoMfa"), e.message);
  }
});

$("formMfa").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const sesion = await API.json("/api/auth/mfa/activar", { method: "POST", json: { codigo: $("codigoMfa").value.trim() } });
    API.guardarSesion(sesion);
    $("seccionMfa").classList.add("d-none");
    UI.aviso($("avisoGeneral"), "MFA activado correctamente.", "success");
    $("contenido").classList.remove("d-none");
    await Promise.all([cargarCategorias(), cargarAuditoria()]);
    await cargarUsuarios();
  } catch (error) {
    UI.aviso($("avisoMfa"), error.message);
  }
});

// ------------------------------------------------------------------ gestores

function nombreCategoria(id) {
  const c = categorias.find((x) => x.id === id);
  return c ? c.nombre : "-";
}

async function cargarUsuarios() {
  const usuarios = await API.json("/api/auth/usuarios");
  const tbody = $("tablaUsuarios");
  UI.limpiar(tbody);
  for (const u of usuarios) {
    const fila = UI.el("tr");
    const estado = !u.activo ? "Desactivado" : u.bloqueado ? "Bloqueado" : "Activo";
    fila.append(
      UI.el("td", "", u.email),
      UI.el("td", "", u.rol),
      UI.el("td", "", u.rol === "gestor" ? nombreCategoria(u.categoria_id) : "-"),
      UI.el("td", "", u.mfa_activo ? "Sí" : "No"),
      UI.el("td", "", estado)
    );
    const acciones = UI.el("td", "text-end text-nowrap");
    if (u.rol === "gestor") {
      const boton = UI.el("button", "btn btn-sm btn-outline-secondary me-1", u.activo ? "Desactivar" : "Activar");
      boton.type = "button";
      boton.addEventListener("click", () => modificar(u.id, { activo: !u.activo }));
      acciones.append(boton);
      if (u.bloqueado) {
        const desbloquear = UI.el("button", "btn btn-sm btn-outline-warning", "Desbloquear");
        desbloquear.type = "button";
        desbloquear.addEventListener("click", () => modificar(u.id, { desbloquear: true }));
        acciones.append(desbloquear);
      }
    }
    fila.append(acciones);
    tbody.append(fila);
  }
}

async function modificar(id, cambios) {
  try {
    await API.json("/api/auth/usuarios/" + encodeURIComponent(id), { method: "PATCH", json: cambios });
    await Promise.all([cargarUsuarios(), cargarAuditoria()]);
  } catch (e) {
    UI.aviso($("avisoGestor"), e.message);
  }
}

$("formGestor").addEventListener("submit", async (e) => {
  e.preventDefault();
  UI.ocupado($("crearGestor"), true, "Creando...");
  try {
    await API.json("/api/auth/usuarios", {
      method: "POST",
      json: { email: $("gEmail").value.trim(), password: $("gPassword").value, categoria_id: Number($("gCategoria").value) },
    });
    $("formGestor").reset();
    UI.aviso($("avisoGestor"), "Gestor creado.", "success");
    await Promise.all([cargarUsuarios(), cargarAuditoria()]);
  } catch (error) {
    UI.aviso($("avisoGestor"), error.message);
  } finally {
    UI.ocupado($("crearGestor"), false);
  }
});

// ------------------------------------------------------------------ categorías

async function cargarCategorias() {
  categorias = await API.json("/api/reports/categorias");
  const ul = $("listaCategorias");
  UI.limpiar(ul);
  $("gCategoria").replaceChildren();
  for (const c of categorias) {
    ul.append(UI.el("li", "", c.nombre));
    $("gCategoria").append(new Option(c.nombre, String(c.id)));
  }
}

$("formCategoria").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await API.json("/api/reports/categorias", { method: "POST", json: { nombre: $("nombreCategoria").value.trim() } });
    $("nombreCategoria").value = "";
    await Promise.all([cargarCategorias(), cargarAuditoria()]);
  } catch (error) {
    UI.aviso($("avisoCategoria"), error.message);
  }
});

// ------------------------------------------------------------------ auditoría

async function cargarAuditoria() {
  const entradas = await API.json("/api/reports/auditoria?limite=100");
  const tbody = $("tablaAuditoria");
  UI.limpiar(tbody);
  for (const a of entradas) {
    const fila = UI.el("tr");
    fila.append(
      UI.el("td", "", String(a.id)),
      UI.el("td", "text-nowrap", new Date(a.fecha).toLocaleString("es-ES")),
      UI.el("td", "huella", a.usuario_id.slice(0, 8)),
      UI.el("td", "", a.accion),
      UI.el("td", "huella", a.denuncia_id ? a.denuncia_id.slice(0, 8) : "-"),
      UI.el("td", "huella", a.hash.slice(0, 16) + "...")
    );
    tbody.append(fila);
  }
}

$("verificar").addEventListener("click", async () => {
  try {
    const r = await API.json("/api/reports/auditoria/verificar");
    if (r.correcta) {
      UI.aviso($("avisoAuditoria"), "Cadena íntegra: " + r.entradas + " entradas verificadas.", "success");
    } else {
      UI.aviso($("avisoAuditoria"), "Cadena alterada a partir de la entrada " + r.primera_entrada_erronea + ".");
    }
  } catch (e) {
    UI.aviso($("avisoAuditoria"), e.message);
  }
});

$("salir").addEventListener("click", async () => {
  await API.cerrarSesion();
  window.location.replace("acceso.html");
});

iniciar();
