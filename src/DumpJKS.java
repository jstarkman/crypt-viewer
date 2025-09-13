import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Base64.Encoder;
import java.util.Enumeration;
import java.util.Scanner;

/**
 * Build with {@code
 * javac --source 8 --target 8 ./DumpJKS.java
 * }
 */
public class DumpJKS {
	private static final Encoder BASE64_PEM = Base64.getMimeEncoder(64, new byte[] { 0x0A });

	public static void main(String[] args) throws GeneralSecurityException, IOException {
		final String path = args[0];
		final String password = passwordFromStdin();
		final KeyStore ks;
		try {
			ks = KeyStore.getInstance(new File(path), password.toCharArray());
		} catch (IOException e) {
			final Throwable cause = e.getCause();
			if (cause instanceof UnrecoverableKeyException) {
				System.err.println(cause.getMessage());
			} else {
				System.err.println(e.getMessage());
			}
			e.printStackTrace();
			System.exit(1);
			return;
		}
		final Enumeration<String> aliases = ks.aliases();
		while (aliases.hasMoreElements()) {
			final String alias = aliases.nextElement();
			final Certificate cert = ks.getCertificate(alias);
			if (cert instanceof X509Certificate) {
				final X509Certificate x509 = (X509Certificate) cert;
				final byte[] der = x509.getEncoded();
				final String escapedPEM = escapedPEMFromDER(der);
				System.out.printf("{ \"alias\":\"%s\", \"pem\":\"%s\" }\n", alias, escapedPEM);
			} else {
				System.err.println("Did not recognize cert with alias " + alias);
			}
		}
	}

	private static String passwordFromStdin() {
		try (final Scanner s = new Scanner(System.in)) {
			return s.nextLine();
		}
	}

	private static String escapedPEMFromDER(byte[] der) {
		final String base64 = BASE64_PEM.encodeToString(der)
				.replace("\n", "\\n");
		return new StringBuilder()
				.append("-----BEGIN CERTIFICATE-----\\n")
				.append(base64)
				.append("\\n-----END CERTIFICATE-----\\n")
				.toString();
	}
}
