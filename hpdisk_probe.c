/*
 * Thin wrapper around the original TrueCrypt 4.3a volume header parser.
 *
 * This file does not reimplement the crypto. It only feeds candidate
 * passwords and candidate header offsets into VolumeReadHeader().
 */

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Password.h"
#include "Crypto.h"
#include "Volumes.h"

static void usage(const char *prog)
{
	fprintf(stderr, "Usage: %s <hp.disk> <password-file> [offset ...]\n", prog);
	fprintf(stderr, "Example: %s hp.disk password_candidates.txt 0 0x80 0x400000\n", prog);
}

static int parse_offset(const char *s, uint64_t *out)
{
	char *end = NULL;
	unsigned long long v = strtoull(s, &end, 0);
	if (s[0] == '\0' || end == s || *end != '\0')
		return 0;
	*out = (uint64_t) v;
	return 1;
}

static int build_password(const char *line, Password *pw)
{
	size_t len = strlen(line);
	while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
		len--;

	if (len == 0 || len > MAX_PASSWORD)
		return 0;

	pw->Length = (int) len;
	memset(pw->Text, 0, sizeof(pw->Text));
	memcpy(pw->Text, line, len);
	return 1;
}

static int probe_at_offset(FILE *fp, uint64_t offset, const Password *pw)
{
	char header[HEADER_SIZE];
	PCRYPTO_INFO ci = NULL;
	char ea_name[128];
	int status;

	if (fseeko(fp, (off_t) offset, SEEK_SET) != 0)
		return 0;

	if (fread(header, 1, sizeof(header), fp) != sizeof(header))
		return 0;

	status = VolumeReadHeader(header, (Password *) pw, &ci);
	if (status == ERR_CIPHER_INIT_WEAK_KEY)
		status = 0;

	if (status == 0 && ci != NULL)
	{
		printf("MATCH offset=%#" PRIx64 " hash=%s ea=%s mode=%s hidden_size=%" PRIu64 "\n",
			offset,
			HashGetName(ci->pkcs5),
			EAGetName(ea_name, ci->ea),
			EAGetModeName(ci->ea, ci->mode, 1),
			(uint64_t) ci->hiddenVolumeSize);
		crypto_close(ci);
		return 1;
	}

	if (ci != NULL)
		crypto_close(ci);
	return 0;
}

int main(int argc, char **argv)
{
	FILE *disk = NULL;
	FILE *pwf = NULL;
	char line[256];
	uint64_t offsets[32];
	size_t offset_count = 0;
	size_t line_no = 0;
	int found = 0;

	if (argc < 3)
	{
		usage(argv[0]);
		return 2;
	}

	if (argc == 3)
	{
		offsets[offset_count++] = 0;
		offsets[offset_count++] = 0x80;
		offsets[offset_count++] = 0x400000;
	}
	else
	{
		for (int i = 3; i < argc && offset_count < 32; i++)
		{
			if (!parse_offset(argv[i], &offsets[offset_count]))
			{
				fprintf(stderr, "invalid offset: %s\n", argv[i]);
				return 2;
			}
			offset_count++;
		}
	}

	disk = fopen(argv[1], "rb");
	if (!disk)
	{
		fprintf(stderr, "cannot open %s: %s\n", argv[1], strerror(errno));
		return 1;
	}

	pwf = fopen(argv[2], "rb");
	if (!pwf)
	{
		fprintf(stderr, "cannot open %s: %s\n", argv[2], strerror(errno));
		fclose(disk);
		return 1;
	}

	while (fgets(line, sizeof(line), pwf))
	{
		Password pw;
		line_no++;

		if (!build_password(line, &pw))
			continue;

		for (size_t i = 0; i < offset_count; i++)
		{
			if (probe_at_offset(disk, offsets[i], &pw))
			{
				printf("PASSWORD %.*s\n", pw.Length, pw.Text);
				found = 1;
				goto done;
			}
		}
	}

done:
	fclose(pwf);
	fclose(disk);

	if (!found)
	{
		fprintf(stderr, "no match found\n");
		return 1;
	}

	return 0;
}
