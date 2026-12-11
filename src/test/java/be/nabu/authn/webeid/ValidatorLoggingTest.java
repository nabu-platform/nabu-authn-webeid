package be.nabu.authn.webeid;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ValidatorLoggingTest {
	@Test
	void refusesEnabledUpstreamWarnings() throws Exception {
		String setting = "org.slf4j.simpleLogger.log.eu.webeid.security";
		System.setProperty(setting, "warn");
		try (var cards = new CardFixture()) {
			var failure = assertThrows(IllegalStateException.class, cards::configuration);
			assertEquals("Disable sensitive Web eID validator logging before configuration", failure.getMessage());
			assertNull(failure.getCause());
			assertEquals(0, cards.requests());
		}
		finally {
			System.clearProperty(setting);
		}
	}
}
