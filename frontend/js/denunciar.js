"use strict";

const formulario = document.getElementById("formulario");
const selectCategoria = document.getElementById("categoria");
const descripcion = document.getElementById("descripcion");
const zonaMensajes = document.getElementById("mensajes");
const botonEnviar = document.getElementById("enviar");

async function cargarCategorias() {
  try {
    const categorias = await API.json("/api/reports/categorias");
    selectCategoria.replaceChildren(new Option("Seleccione una categoría", ""));
    for (const c of categorias) selectCategoria.append(new Option(c.nombre, String(c.id)));
  } catch (e) {
    UI.aviso(zonaMensajes, "No se han podido cargar las categorías: " + e.message);
  }
}

// Prueba de trabajo anti-spam: el navegador busca un número que haga que el hash SHA-256
// empiece por N bits a cero. No se usa ningún CAPTCHA externo, así que no salen datos a terceros.
async function resolverReto() {
  const { reto, dificultad } = await API.json("/api/reports/reto");
  const codificador = new TextEncoder();
  for (let nonce = 0; ; nonce++) {
    const resumen = new Uint8Array(await crypto.subtle.digest("SHA-256", codificador.encode(reto + ":" + nonce)));
    if (bitsCeroIniciales(resumen) >= dificultad) return { reto, nonce: String(nonce) };
  }
}

function bitsCeroIniciales(bytes) {
  let bits = 0;
  for (const b of bytes) {
    if (b === 0) {
      bits += 8;
      continue;
    }
    bits += Math.clz32(b) - 24;
    break;
  }
  return bits;
}

function validar() {
  const errores = [];
  if (!selectCategoria.value) errores.push("Seleccione una categoría.");
  if (document.getElementById("titulo").value.trim().length < 5) errores.push("El título debe tener al menos 5 caracteres.");
  if (descripcion.value.trim().length < 20) errores.push("La descripción debe tener al menos 20 caracteres.");
  const ficheros = document.getElementById("ficheros").files;
  if (ficheros.length > 5) errores.push("Puede adjuntar como máximo 5 ficheros.");
  for (const f of ficheros) if (f.size > 10 * 1024 * 1024) errores.push("El fichero " + f.name + " supera los 10 MB.");
  return errores;
}

async function subirAdjuntos(codigo) {
  const ficheros = Array.from(document.getElementById("ficheros").files);
  const zona = document.getElementById("estadoAdjuntos");
  if (!ficheros.length) return;
  const lista = UI.el("ul", "list-group mb-3");
  zona.replaceChildren(UI.el("h3", "h6", "Adjuntos"), lista);
  for (const fichero of ficheros) {
    const item = UI.el("li", "list-group-item", fichero.name + ": subiendo...");
    lista.append(item);
    const datos = new FormData();
    datos.append("codigo", codigo);
    datos.append("fichero", fichero);
    try {
      await API.json("/api/files/informante", { method: "POST", body: datos });
      item.textContent = fichero.name + ": subido correctamente";
      item.classList.add("list-group-item-success");
    } catch (e) {
      item.textContent = fichero.name + ": " + e.message;
      item.classList.add("list-group-item-danger");
    }
  }
}

formulario.addEventListener("submit", async (evento) => {
  evento.preventDefault();
  const errores = validar();
  if (errores.length) {
    UI.aviso(zonaMensajes, errores.join(" "));
    return;
  }
  UI.limpiar(zonaMensajes);
  UI.ocupado(botonEnviar, true, "Verificando y enviando (puede tardar unos segundos)...");
  try {
    const { reto, nonce } = await resolverReto();
    const acuse = await API.json("/api/reports/denuncias", {
      method: "POST",
      json: {
        categoria_id: Number(selectCategoria.value),
        titulo: document.getElementById("titulo").value.trim(),
        descripcion: descripcion.value.trim(),
        reto,
        nonce,
      },
    });
    document.getElementById("codigo").textContent = acuse.codigo;
    document.getElementById("fecha").textContent = UI.fecha(acuse.fecha_recepcion);
    document.getElementById("huella").textContent = acuse.huella;
    formulario.classList.add("d-none");
    document.getElementById("resultado").classList.remove("d-none");
    await subirAdjuntos(acuse.codigo);
  } catch (e) {
    UI.aviso(zonaMensajes, e.message);
  } finally {
    UI.ocupado(botonEnviar, false);
  }
});

descripcion.addEventListener("input", () => {
  document.getElementById("contador").textContent = String(descripcion.value.length);
});

document.getElementById("copiar").addEventListener("click", async () => {
  await navigator.clipboard.writeText(document.getElementById("codigo").textContent);
  document.getElementById("copiar").textContent = "Copiado";
});

cargarCategorias();
