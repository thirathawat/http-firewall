# http-firewall

[![CI][ci-badge]][ci]
[![License: MIT][license-badge]](LICENSE)

`http-firewall` is a command that runs in front of one web application. It refuses
requests that look like an attack, and withholds responses that contain text that must
not leak. It's written in Go, and is a single program without a database or a service
behind it.

The built-in rules find common forms of SQL injection, cross-site scripting (XSS), path
traversal, and command injection. They're a second line of defense while you fix the
application, not a replacement for that. If you need broad coverage, use a firewall with
the [OWASP Core Rule Set][crs] instead. For what else this one leaves out, see
[Limitations](#limitations).

## Before you begin

Install the following tools on Linux or macOS:

*   [Go](https://go.dev/doc/install) 1.27.5 or later.
*   [`curl`](https://curl.se/) and [Python](https://www.python.org/downloads/) 3, for the
    examples. The firewall itself doesn't need them.

## Get started

1.  Install the command:

    ```sh
    go install github.com/thirathawat/http-firewall@latest
    ```

    Go installs it in `$(go env GOPATH)/bin` unless you set `GOBIN`. Make sure
    that the directory is in your `PATH`.

1.  Start a small website to protect. If you have an application already, use its URL in
    the next step instead.

    ```sh
    mkdir site
    echo 'Hello from the application' > site/index.html
    python3 -m http.server 3000 --bind 127.0.0.1 --directory site
    ```

1.  In another terminal, start the firewall:

    ```sh
    http-firewall -origin http://127.0.0.1:3000
    ```

    It listens on `127.0.0.1:8080` and writes its log to standard error.

1.  In a third terminal, send an ordinary request:

    ```sh
    curl http://127.0.0.1:8080/
    ```

    The output is the following:

    ```none
    Hello from the application
    ```

1.  Send an attack:

    ```sh
    curl 'http://127.0.0.1:8080/?q=%3Cscript%3E'
    ```

    The firewall answers instead of the application. The ID differs each time:

    ```none
    Forbidden
    Request ID: 42K7EZZQNWLZXTUSKWI753GKGP
    ```

    The log has the reason under the same ID:

    ```none
    time=2026-12-24T00:21:50.531+07:00 level=WARN msg="block request" request_id=42K7EZZQNWLZXTUSKWI753GKGP status=403 reason=attack rules=xss-script-tag score=5 client=127.0.0.1:55242 method=GET path=/
    ```

1.  To stop the firewall, press Control+C in its terminal. Requests that are still
    running get 5 seconds to finish.

## Protect your application

An ordinary request can look like an attack. Examples are an article with commands, HTML
with a relative link such as `../images/a.png`, a text such as `Bags & more
https://shop.example`, and by chance an uploaded file. Find such requests before you block
anything:

1.  Start the firewall with the `-log-only` option, and send the requests of your users
    through it:

    ```sh
    http-firewall -origin http://127.0.0.1:3000 -log-only
    ```

1.  Look for `would block` in the log:

    *   If an ordinary request is there with `rules`, add an [exception](#exceptions) for
        them and its path.
    *   For the reason `body too large`, increase `max_body_bytes`. For `value not allowed`,
        change the [endpoint](#endpoints). There's no setting for `compressed body`.
    *   For an ordinary response with `patterns`, change the pattern that matches it. For
        `response too large`, increase `max_bytes`. If the application sends compressed or
        partial text, change that there, or don't use [response patterns](#responses).

1.  When only attacks are left, start the firewall without the option.

1.  Make sure that clients can't reach the application directly. Otherwise, they can go
    around the firewall.

## Options

| Option | Default | Description |
| --- | --- | --- |
| `-origin` | Required | URL of the application, with only a scheme and a host, such as `http://127.0.0.1:3000` |
| `-listen` | `127.0.0.1:8080` | Address and port for clients |
| `-config` | None | JSON file with your own rules and limits. See [Configuration](#configuration) |
| `-log-only` | Off | Logs what the firewall would block, and lets it through |

## Configuration

All fields of the config file are optional. For an example that uses each of them, see
[`examples/config.json`](examples/config.json). The firewall reads the file when it
starts, and doesn't start if a name is unknown or a value isn't valid.

| Field | Default | Description |
| --- | --- | --- |
| `threshold` | `5` | Score from which a request is an attack |
| `max_body_bytes` | `1048576` | Size of the largest request body that the firewall accepts |
| `rules` | None | [Your own rules](#rules) |
| `exceptions` | None | [Rules to turn off for some paths](#exceptions) |
| `endpoints` | None | [Fields that accept only some values](#endpoints) |
| `response` | None | [Text that must not leave the application](#responses) |

### Rules

Each rule has a score. The firewall adds up the scores of all rules that match a request,
and blocks it if the sum reaches `threshold`. Your rules are added to the built-in ones:

| Rule | Score |
| --- | --- |
| `sql-union-select`, `sql-condition`, `sql-comment-after-quote`, `sql-statement`, `sql-delay` | 5 |
| `sql-subquery`, `sql-system-table` | 3 |
| `xss-script-tag`, `xss-event-handler`, `xss-javascript-url`, `xss-active-element` | 5 |
| `path-traversal`, `system-file` | 5 |
| `command-with-argument`, `command-alone`, `shell-function` | 5 |

The following config adds a rule:

```json
{
  "rules": [
    {"id": "cloud-metadata", "pattern": "169\\.254\\.169\\.254", "score": 5}
  ]
}
```

A pattern is a [regular expression of Go][syntax]. It's searched in the path, the query,
the host, the values of header fields, and the body, each as the client sent it and after
decoding. Case doesn't matter, and `.` also matches a line break.

Before the search, the firewall splits letters from their accents, and replaces special
forms of characters by plain ones, in the text and in your pattern. For example, full-width
letters become ASCII letters. This has some effects on patterns:

*   The pattern `[é]` also matches `e`. Write `é` without brackets.
*   A character escape such as `\x{ff1c}` never matches, if the firewall replaces that
    character. Write the character itself.
*   A character such as `…` becomes three dots, each of which matches any character. Write
    `\.\.\.`.

### Exceptions

An exception turns off rules for a path. If the path ends in a slash, the exception is for
everything below it, but not for the path without the slash. The following config lets
authors embed pages in articles:

```json
{
  "exceptions": [
    {"path": "/articles", "rules": ["xss-active-element"]},
    {"path": "/articles/", "rules": ["xss-active-element"]}
  ]
}
```

The path `/` stands for the whole application. Write other paths without escapes, such as
`/a b` for `/a%20b`. They can't have `%`, `;`, `?`, `#`, or a backslash. If a request has
a path that applications read in different ways, such as `/articles/../admin`, only
exceptions for `/` apply to it.

### Endpoints

If an endpoint has a vulnerability that depends on one field, you can restrict the field
until the application is fixed. The following config lets new users choose only two roles:

```json
{
  "endpoints": [
    {
      "id": "signup-role",
      "method": "POST",
      "path": "/api/users",
      "field": "role",
      "allowed_values": ["guest", "member"]
    }
  ]
}
```

Every request to the endpoint must have a JSON object as its body, and a content type for
JSON. The field must be at the top level, with a string or a list of strings. An object
without the field is allowed. The firewall refuses all requests to the endpoint
that applications could read in different ways, such as forms, or objects that have the
field twice.

The path stands for one endpoint, also with an extension such as `.json`. If a request has
a path that applications read in different ways, such as `/api/x/../users`, the firewall
treats it as a request for the endpoint if it has all parts of the path. For an endpoint
with the path `/`, that's every such request. The firewall doesn't recognize the endpoint
in a path that's encoded more than twice, or that has invalid UTF-8, invisible characters,
or full-width letters in a name.

The method can also come from the `X-HTTP-Method-Override`, `X-HTTP-Method`, or
`X-Method-Override` field, but the firewall doesn't look for a `_method` parameter.

The endpoint needs more than one entry in the following cases:

*   A front controller such as `/index.php/api/users` leads to it too.
*   The application accepts another name for the field, such as `userRole` for `user_role`.

### Responses

With at least one response pattern, the firewall reads each text response before the client
gets it. If a pattern matches, the client gets the status `502 Bad Gateway` instead. The
following config withholds private keys:

```json
{
  "response": {
    "max_bytes": 1048576,
    "patterns": [
      {"id": "private-key", "pattern": "-----BEGIN [A-Z ]*PRIVATE KEY-----"}
    ]
  }
}
```

Patterns work like those of [rules](#rules), so case doesn't matter here either. If you
leave out `max_bytes`, it's 1048576 (1 MiB).

The firewall also withholds text that it can't search: text that is larger than
`max_bytes`, is compressed, or is only a part of a file. Text means the following:

*   All `text`, `message`, and `multipart` types
*   Types with one of these formats in their name: `csv`, `ecmascript`, `graphql`,
    `javascript`, `json`, `json5`, `jsonl`, `jsonlines`, `jwt`, `ndjson`, `pem`, `sh`, `sql`,
    `toml`, `urlencoded`, `xml`, `yaml`, or `yml`
*   Responses without a valid type

The firewall doesn't search the following:

*   Images and other binary types, including `application/octet-stream`
*   Header fields and trailers
*   Streams of events (`text/event-stream`) and of images (`multipart/x-mixed-replace`)

Other text responses arrive only when they're complete, so don't use response patterns for
an application that streams text in another type. With `-log-only`, all responses arrive
without a delay. The log has the reason after the end of the response, or as soon as it's
larger than `max_bytes`. If the client leaves before that, the log has nothing.

## Responses of the firewall

| Status | Reason |
| --- | --- |
| `400 Bad Request` | The body or the target of the request isn't valid HTTP |
| `403 Forbidden` | The request looks like an attack, or has a value that an endpoint doesn't accept |
| `405 Method Not Allowed` | The client used the method `CONNECT` |
| `408 Request Timeout` | The client paused for 60 seconds while it sent the body |
| `413 Content Too Large` | The body is larger than `max_body_bytes` |
| `415 Unsupported Media Type` | The body is compressed, so the firewall can't search it |
| `431 Request Header Fields Too Large` | The header fields are larger than about 36 KiB |
| `502 Bad Gateway` | The application can't be reached or sent no valid response, or the firewall withheld the response |
| `504 Gateway Timeout` | The application didn't start to answer within 60 seconds |

The application can send the same statuses. Responses of the firewall have a request ID,
which is also in its log. Requests that the firewall can't read as HTTP, or whose header
fields are too large, get no ID and aren't in the log.

The log never contains the query, header fields, or bodies, because they can contain
passwords. It does contain the path, so don't put secrets there.

## Limitations

*   **Encryption.** The firewall accepts only unencrypted HTTP. To offer HTTPS, put a
    server that handles it in front. The firewall then still sets `X-Forwarded-Proto` to
    `http`, and removes `Forwarded`. Configure the application to treat every request as
    HTTPS, and redirect from HTTP to HTTPS in the server in front.
*   **Address of the client.** The firewall replaces `X-Forwarded-For` by the address that
    connects to it. Behind another proxy, the application and the log see the address of
    that proxy.
*   **Attacks that depend on many requests.** There's no limit on the number of requests,
    and no list of blocked addresses.
*   **Processor time.** On an Apple M-series processor, the firewall needs about 0.1
    seconds for 1 MiB of ordinary text, and 1 to 4 seconds for 1 MiB of a compressed or
    encrypted file. An attacker can create a body of that size that takes about 10
    seconds.
*   **Memory.** The firewall holds the whole body in memory, in several decoded forms. A
    request that an attacker creates can need about 120 times the size of its body. With
    response patterns, a text response needs about as much for its size. There's no limit
    on how many requests run at the same time. If your application doesn't need large
    bodies, set a lower `max_body_bytes`.
*   **Unknown attacks.** The built-in rules find common forms only. For example, they
    don't look for `ORDER BY` in SQL injection, for most conditions after a double
    quotation mark, or for an attack that is split over header fields with the same name.
*   **Encodings.** The firewall decodes percent-encoding twice, and JSON escapes once. It
    doesn't decode HTML entities, base64, UTF-7, EBCDIC, or JSON inside of a JSON string.
*   **Uploads.** An uploaded file is part of the body, so the size limit and all rules
    apply to it. In tests, about 1 of 100 images and documents, and 1 of 30 files with 1
    MiB of random bytes matched a rule by chance. Larger files match more often. To accept
    them, add exceptions for the path of the upload. The firewall isn't suitable for large
    uploads.
*   **WebSocket.** The firewall checks the request that opens a connection, but not the
    messages after it. When the firewall stops, it closes these connections.
*   **Header fields.** The fields of a request can have up to about 36 KiB in total. The
    application must not trust fields such as `X-Real-IP` or `X-Original-URL`, which the
    firewall passes on from the client. If it uses `X-Original-URL` as the path, exceptions
    and endpoints don't work.
*   **Protocols.** The firewall supports HTTP/1.0 and HTTP/1.1. It isn't tested on Windows.

## Contribute

To report a bug or suggest a change, [open an issue][issues]. To work on the code,
see [Contribute to http-firewall](CONTRIBUTING.md). To report a vulnerability, follow
the [security policy](SECURITY.md).

## License

This project is available under the [MIT License](LICENSE).

[ci]: https://github.com/thirathawat/http-firewall/actions/workflows/ci.yml
[ci-badge]: https://github.com/thirathawat/http-firewall/actions/workflows/ci.yml/badge.svg?branch=main
[crs]: https://coreruleset.org/
[issues]: https://github.com/thirathawat/http-firewall/issues
[license-badge]: https://img.shields.io/badge/license-MIT-blue.svg
[syntax]: https://pkg.go.dev/regexp/syntax
