<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex">
  <title>{{ $judul }}</title>
  <style>
    body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f6f9;color:#1d2733;font:16px/1.6 system-ui,sans-serif}
    main{max-width:30rem;padding:2rem 1.5rem;text-align:center}
    p{margin:.5rem 0 0;color:#4d5a69} b{display:block;font-size:4rem;line-height:1;color:#173454} h1{margin:1rem 0 0;font-size:1.4rem}
  </style>
</head>
<body><main><b>{{ $status }}</b><h1>{{ $judul }}</h1><p>{{ $pesan }}</p></main></body>
</html>
