package net.marblet.controller

import kotlinx.html.*

internal fun FlowContent.csrfField(token: String) {
    hiddenInput(name = "csrf") { value = token }
}

internal fun HTML.identityPage(pageTitle: String, content: MAIN.() -> Unit) {
    lang = "ja"
    head {
        meta(charset = "utf-8")
        meta(name = "viewport", content = "width=device-width, initial-scale=1")
        title { +"$pageTitle | Identity Playground" }
        style {
            unsafe {
                +"""
                body{font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem;color:#172b4d;background:#f7f9fc}
                main{background:white;border:1px solid #dfe5ed;border-radius:12px;padding:2rem}label{display:block;margin:1rem 0}
                input{display:block;box-sizing:border-box;width:100%;padding:.7rem;margin-top:.4rem}button{padding:.7rem 1rem;cursor:pointer;margin:.5rem 0}
                [role=alert]{color:#a51c30}a{display:inline-block;margin-top:1rem}
                """.trimIndent()
            }
        }
    }
    body {
        main {
            h1 { +pageTitle }
            content()
        }
    }
}
