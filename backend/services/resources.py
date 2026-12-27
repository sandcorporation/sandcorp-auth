"""Adding a resource from the command line (`manage.py resources create`, #244), with the checks
the admin's add form makes. It starts closed (`Resource.member_access`)."""

from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction

from oauth.models import Resource
from services import audit


class ResourceRefused(ValueError):
    pass


def create_resource(name: str, url: str, *, actor: str, ip: str = "") -> Resource:
    """A new closed resource, with an audit record. An existing URL is left as it is. Raises
    ResourceRefused."""
    resource = Resource(name=name.strip(), url=url.strip())
    exists = f"이미 있는 리소스입니다: {resource.url}"
    if Resource.objects.filter(url=resource.url).exists():
        raise ResourceRefused(exists)
    try:
        resource.full_clean()
    except ValidationError as error:
        raise ResourceRefused(
            " ".join(f"{field}: {' '.join(said)}" for field, said in error.message_dict.items())
        ) from None
    try:
        with transaction.atomic():
            resource.save(force_insert=True)
            audit.record(
                audit.RESOURCE_CREATED,
                actor=actor,
                ip=ip,
                detail={
                    "resource": resource.url,
                    "name": resource.name,
                    "member_access": resource.member_access,
                },
            )
    except IntegrityError:  # another one made it in between
        raise ResourceRefused(exists) from None
    return resource
