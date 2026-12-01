package app.hatchlock.legacy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

public class LegacyTokenReaderTest {

    private final LegacyTokenReader reader = new LegacyTokenReader();

    /** Tokens created by the previous implementation (commit 1f340b4) - the reader must reproduce them exactly. */
    public static Stream<Arguments> knownTokens() {
        return Stream.of(
                Arguments.of("1", 12345L, ")sc8l[vD$jGIRZUY5(;[", "qBGMZI4xpnq7SOD+mAemA2/4syKwN8g7yiWgWk5zJRQEzaP5zKuVqHB2mCCo5diEsHzG0Z6IMYOOVQV4Gm86q0Luo/bPqD9vy1bG6g67ltWls6kJijC87RyXl7WJsZp7MCNv53UZRkOINBAAPNxNdYDvB2rAqIL61FDooLLMNiNZPGbydGmlE8xvFfa+XbisT9O/NDLLYt3sO06PNsqNwuLApcSOjQYOwYyt2sSHoLcm9q5Rodfsah0Fp7Jm5CAIUAUyS7ifE6NT6Sbpz2qFjFuUmA3ZHiu1Hb2ykiofvYsplgWgirJ6MnSwlB846/DFOS5rHgXpE971hOWwMiBm6Ay4wRjEE9tJNhOLkAlfTvLBCDmCOiShUbMbowIPVw9SSZGBEl4cJh0OyHhhTzBHPBGozEhElVDT/4pLDciPaEhu0Y2ms2zADbQz17bSwu0v+0JZjwFP3mTtfITonAgpj+aW0lgRC4AdBgndky0EFuI+JfwuM5bw4Uhzb7K3d2bT7/YZztd40z5kwQVMNrAUHyXkCG+/tkIrY+U543oH5GJ01W/N6BHqHZ+GJLJJVvjzK2cdaMZLaxlZVPyJ1Bklq3twg94RQAPZBzooJdN/tUdDaNsurAX+55eLYixwS2jsanufVc1PR6RYTsJHX9JKWOWvDZz1HnvEnvNklO0lXd6NeXh2S36ZuxaK8LJFLMk+0qK7oj2GajbVfvlVJm2XwWkasnu7/+Y1RjPeNjPsrsIXpEIJFCPZNIETzjDvG8GNIiKa3s9+zcbIc9Z1m/pcmVOpvEdI7JL3IBO+LnoNQjWKVTDNswj/gqeM6nuNOK/pD8TNIZHZCQhI9R1C9OztbSrjE4xooZ7u"),
                Arguments.of("correct horse", -987654321L, "=$PlqPBb", "Ar9s7ZE9FcIF4ly218Q7z2Ovrphusuv8d5LA1l/aTufOysLpxJAkPt4Rv5fxsBunp9eKIi8ZxclNqLIUw/X7tedu4r/8oDao9XtU62wJLQJ0Xs5Gbgq8Z8VNzropilevef4NMj3h9JXCXsuLc90ERi/wZhRjRx+qdouOzaWep3WEzNMuk5umbey5LKpS8XpOnusYEv6k4tCDocEUZG5C/6Gwt+SepOrBshrxis9dQtmQLcmrbbxpZuPEdcWA19YVzzoOPjY9aqYMw+4mt479mCOypCt80lZVCKI1LEB9o9rvwHnc9iEZopLRwrCyVYDKUcPioNPwn+v9R37kHamqE5WIqjUodEbShfjUUdKj4tpGbqWh+kYE7pRmJIh46y8EPuaBcvQ57RmGFEj19FSPUwyD7YJiR7umkP3BVqp7P4NG0C9kcFI4MRs5Bbi/Mt93ERHh/ZuICEip1kG3gOhXCvVFxITjlkZO2x8jpRTE9iZDhHANtrjEQTPQbDFQ28RtyvX8PZHgHytihPdosYCKzwPqRuJzSQjorGl5pTQOR7ywy3+EA2YBPOEBo74na5REOwvmC92ZMCH94+fw6Ob7HPN1JGyJRPO/0dQR9AifATbPiGx5zjoi+shizHcz9fR0xtadFeuhjXwvuR0Ru6pDdBbPYi77UnOfnEhXP4zHaoNPFrOIFXcKvtqfBiWpF7GJwtnfn61liM5iA+5l+4IqAzZV6sD1R3/w5YhQkQUW3MJeuqqwtWoQmX1jXYtEnAqiOQ+q3CCWhm3S/g5IXVLx8vovpMZdujbFG5vo4DnjnjKKwQ7fxhXN3jBi5awaOfLshq6OcZM8Y/wHYfGBpduS0SH03cI="),
                Arguments.of("Ünïcödé-Pässwörd", 0L, "[M9x.kpuKheeY/6Ww-IV9ow[xBSW)qB=52]o$z47", "qrRsH4Svadht/zXLbZMQlBb93lKBRypXbI7gmvEkhQtWVevyK/yJZ4pdPhkFauswIlx0DHsZi7V2eSIwAqkDUy8yiKsUpr2IB1kMVC+l2wJ2S4kEmaYsIsznGl/l8oq+c7dlaTpJ36+FrCvuajexmroXTcXF+RmJf4mycnIHV1PMrJhykO9tByuLh57f1JfIbHAyzGK73skVB7Q45Pb4R2V+bDFxO2J1T6hUy+c3t5YmK92LJ2GCEF7rJuitTKCYfu/AVMZjAlUzHdszW9Sb0cQRq7ULkkQKh51Y8LNI/sF5m+y9zPMjDtCCd3GPl3sHjhaA6uqZH5In77kGmR9bS6xc6h2YEQVKmHLLk/0nAQeM5BmpzVirnppzNioqQVZyu4F0w2g9yNFx2QIq0g7ctu16ume1pGsj69tRiic3KKdHNVBC3D9NkSfxhCZ3C5fMKMcq679CQYVkAOd3s8ifi1uNFXuRpSApyHMb7XAu8v+FATQg18hzmsG8CO1i+/ygFWBUiW24JQyW20ygOx8OMDvLLL2Z/68QA+m29sTvdEaC5k7tWKhbZ/VLV8XomoBgIHglc3sNRqTTZGzu2irystLeSP8qZzd3oTL3VY+KHd+o/Az64s3kabJTmAEvUVGB1nzAVx+9Cj59pGzRer69aDAV8uH7jKhZoMotSwRfJKyRv8FokudgLjVox3feFX/i6Uqb1Dk9rAVXYHlB7IBTpuHivg9zEfohJeI0QgSnbmgQqjMQr9khdczpz9p/lNKj0bE3wex2zlIO/k+3p/+xGDO9Y8pHgAxMBnES10WSwhKb30Mkkbc5jH5Qxg6ZsVZFhDAsesKGey22n2fWutHuXBHrgiJWsPaMiHp97XpgLovvzAFZ"),
                Arguments.of("x", 9223372036854775807L, "OOtlsXX/qFQpZ6$oM[XJ2T=5]%-V[pwiw[XWc$30u=nn3V1s-h!;(OYK)CxlnE-%:#J/JjPcHpL/)@", "fM5fMsUUniqGkSjKlBqvryVePVd6F8T7YKglQsP3dqmWb3+JWoschdk/MgRJBvuHKpCY/NTsUWpeEviRYjj7/Xs+wcXISvdSnK0OrI2FZZuFrvCR4ItjS5Y01UBjpIGD15tyAMNou5yhGagtv+itwNXU4A5edjSb354D/2kDE00Ep6tgX5PbWrIXMYfZ/nIUOPOP2SmKqdvAgDervFo4wvaOIkHZESzj2iOxC6IIOd8W7AhYIChCAm66frlN+UVd8QKw73aom/5KDbJr7YXL/NJJA/pDDHmIiypcX86uZZoMXlrV+IHAW/PB+EUnR8fmVSZcbXjOG5UljMg9ki335bqIXtSh/MUP57M5glYk9qNAHEkTFipHm7dvYtPXHP2Kb7g2ILi5YupSXH0t9BHG33iJY812dQ865mq33te+AUkSStkpo8yxgOhY3OLrQdzAhXn89iphtbZY/ZrA7Lq3QbcUbc5UEsrh+4qLaCSimmn6+Zw55f9GI3DwiW0ovMx071hbCoRRMkzxqqgHNP4poUkUo3r65J/QWiQqUWWHolIvNeVXo4d2ArifGfi3fnhul9SX79H2vliMB9Laaqqk+c+cdLchj2kfep7wn+TQ+gd0EkLV8vHkMQ9lw1xGS3Z1DK8UqtdJAxMNJ2ZT4oQENb48/Veum9N5Q1/EBKi4V8KAgGCAypxxpM7oKEYWphFsrUMSKDnei2V/rcR44dJ8xZ5ANFzX342mSBvtnA8DoOK81fNvW6G8U/yituTk79d29Tax9/cdSXsarO5RHSJ4wNN9Mc/xBTWMGT2qVMwvsIi+xTm7/XKka7aZiQC/1jEDK3I37uhoYM2Jh4+RBWAEnzE/thaVo+MM"),
                Arguments.of("legacy master 42", 7L, "D[a!.xMX;=6$YSWcgH/#", "ky0bR6v0KAs2DfWYWI32qLTV8otjOlz3lZ0sAkG885lcCjl5Bxfa9a3GJbNvJMTInb0TosWhlxVreH5hSHRohsidK33OAZcS952kLzqNsOV3dmNFtR/TeD9SL2Fed1rRlSRWO93Nmy/XYyqrWrQT6FqT4CkRael8B5GKFS+kawOWjR4YjfJRRosK8VZE5lt5XEmc41ExWqxw3OHOM1GrlFlhxadJGgTuUqt7OUbTNBiKUKjKh9TCFaIYRf9IZMdkz+2mCS7o2+pwUu9EhKKZq8i2iAzrkfgvAhBdiP/OqiNGM71vkGChYcDVZ316s19EG6kEcG4D5WvQ+SotUDXL6p3sBF2WI5N0Q4VDj1nofd3hgSKb7aK3k3LyyzsoS4wYNdBPrJ0Yb/tY/wOTSpvF1Xxk8QReQx0lHubT0frCqYhma/0zz4RmvM3YNPyfff+B4FhBEAeV8BqsNNJXRegT+mouMwvdlFZ6AWx9W/T4sV2PVY6YLvkW05mDItc/4j892fMVyOAH9Hne19RvoGXkCE/Anfoo1ql71ImRAO0Jl5GASnM13VSWhd1MMRUSyMStIB8fwiBrdYse7wzqnwokKSZ/tTk48Sh7auIcjuawS+ui6DJ3LLqwR4Y7FU+rOJ2mzTWlWeIXFp85jbXLz8tUuXKvnzTD6qErz60P4Kw6F3GtHWXudxbLOmvh7gpL/kbcXv8CVd+ErxzxS7BtjLeFSSMMy8EmdJ+8PH+wQhbRSSZb7e63r7E3WAAgYorWo6QeLHTQpaNUKgZmnKffavbAAXtlIB1zl65EPAnFrVBMxgtMopA5+IwVapYyMZy9/u3hL2RkzRy12cvyN9z1ns6g6pk+YzM7lgOXrblcTQjNbMb2vkQg"));
    }

    @ParameterizedTest
    @MethodSource("knownTokens")
    void readsTokensOfThePreviousImplementation(String password, long pin, String expected, String token) {
        assertEquals(expected, new String(reader.read(password.toCharArray(), pin, token).characters()));
    }

    @Test
    void surroundingWhitespaceIsIgnored() {
        Arguments first = knownTokens().findFirst().orElseThrow();
        Object[] a = first.get();
        assertEquals(a[2], new String(reader.read(((String) a[0]).toCharArray(), (Long) a[1], "  " + a[3] + "\n").characters()));
    }

    @Test
    void wrongPasswordIsRejected() {
        Object[] a = knownTokens().findFirst().orElseThrow().get();
        assertThrows(IllegalArgumentException.class, () -> reader.read("wrong".toCharArray(), (Long) a[1], (String) a[3]));
    }

    @Test
    void wrongPinNeverReturnsTheRightPassword() {
        Object[] a = knownTokens().findFirst().orElseThrow().get();
        for (long pin = 0; pin < 50; pin++) {
            long p = pin;
            try {
                assertNotEquals(a[2], new String(reader.read(((String) a[0]).toCharArray(), p, (String) a[3]).characters()));
            } catch (IllegalArgumentException expected) {
                // a wrong PIN may also be detected
            }
        }
    }

    @Test
    void garbageIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> reader.read("1".toCharArray(), 12345, "not a token"));
    }
}
