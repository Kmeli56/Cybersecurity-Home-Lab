import sys
import xml.etree.ElementTree as ET

arbre = ET.parse(sys.argv[1])
for port in arbre.iter('port'):
    service = port.find('service')
    produit = service.get('product', '') if service is not None else ''
    version = service.get('version', '') if service is not None else ''
    print(port.get('portid'), produit, version)
