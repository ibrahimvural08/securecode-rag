// Fatura XML içe aktarma
import java.io.InputStream;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;

public class InvoiceImport {
    public String readCustomer(InputStream uploadedXml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        DocumentBuilder db = dbf.newDocumentBuilder();
        Document doc = db.parse(uploadedXml);
        return doc.getElementsByTagName("customer").item(0).getTextContent();
    }
}
