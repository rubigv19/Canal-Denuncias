"use strict";

const $ = (id) => document.getElementById(id);

function irAlPanel(rol) {
  window.location.replace(rol === "admin" ? "admin.html" : "panel.html");
}

$("formLogin").addEventListener("submit", async (e) => {
  e.preventDefault();
  UI.limpiar($("aviso"));
  UI.ocupado($("entrar"), true, "Comprobando...");
  const cuerpo = { email: $("email").value.trim(), password: $("password").value };
  const codigo = $("codigoMfa").value.trim();
  if (codigo) cuerpo.codigo_mfa = codigo;
  try {
    const sesion = await API.json("/api/auth/login", { method: "POST", json: cuerpo });
    irAlPanel(sesion.rol);
  } catch (error) {
    if (error.estado === 401 && error.datos && error.datos.detail === "mfa_requerido") {
      $("bloqueMfa").classList.remove("d-none");
      $("codigoMfa").focus();
      UI.aviso($("aviso"), "Introduzca el código de verificación.", "info");
    } else {
      UI.aviso($("aviso"), error.message);
    }
  } finally {
    UI.ocupado($("entrar"), false);
  }
});

// Si ya hay una sesión abierta se entra directamente.
API.refrescar().then((ok) => {
  if (ok) irAlPanel(API.sesion().rol);
});
